# Network access and credentials

A command under Wicket starts with no network. This page covers the ways a profile opens it: named hosts reached through a proxy that Wicket starts for each run, credentials the command never holds, services that sign in for it, and the settings that describe a company network.

The settings below go in a profile, `~/.config/wicket/policies/NAME.toml`, which a run selects with `--policy NAME`. A section says so where a setting also has a place in the account's settings. Each example names its file on its first line and loads as written. A project file can ask for hosts and services, but cannot carry the settings that decide how the network is laid out, where credentials come from or what the command is shown: see [who may set what](../README.md#security-boundaries-and-platform-support).

- [Named hosts and the proxy](#named-hosts-and-the-proxy)
- [Clients that need more than a proxy variable](#clients-that-need-more-than-a-proxy-variable): JVM programs, Maven, SSH and Git over SSH, programs that can only connect
- [Certificates](#certificates)
- [Opened hosts and credentials](#opened-hosts-and-credentials)
- [A credential with a secret inside it](#a-credential-with-a-secret-inside-it)
- [Headers a profile writes](#headers-a-profile-writes)
- [Hosts refused, asked about, or changed while the command runs](#hosts-refused-asked-about-or-changed-while-the-command-runs)
- [Request rules](#request-rules)
- [HTTP/2 and gRPC](#http2-and-grpc)
- [Tokens issued while the command runs](#tokens-issued-while-the-command-runs)
- [Company networks](#company-networks)
- [Where credentials come from](#where-credentials-come-from)
- [Databases and caches without their passwords](#databases-and-caches-without-their-passwords)
- [Requests signed with AWS keys](#requests-signed-with-aws-keys)

## Named hosts and the proxy

```toml
# ~/.config/wicket/policies/api.toml
allow_domains = ["api.example.com", "*.pkg.example.org", "db.example.net:5432"]
```

The command gets no direct network and no DNS. Wicket starts a proxy for the run on a loopback port, and the kernel lets the command reach that one port. An entry without a port covers HTTPS on 443 and plain HTTP on 80, and `*.` matches subdomains only. The proxy resolves each permitted name itself and refuses loopback, private and link-local addresses. TLS passes through unopened, so an allowed host can still receive anything the command can read, and a host that accepts uploads is an exit for data. Plain HTTP is read request by request, and each request is checked on its own. Wicket reports each refusal on standard error with its reason, such as `wicket: egress to example.org:443 is not in allow_domains`.

A loopback port is open to every process on the machine, so the proxy serves only a client that presents a secret made for the run. The secret is part of the proxy's address, `http://wicket:…@127.0.0.1:PORT`, which Wicket puts in `HTTPS_PROXY`, `HTTP_PROXY` and `ALL_PROXY` and in their lowercase forms, so a client that takes its proxy from the environment signs in without further setup. `NO_PROXY` and `no_proxy` keep `localhost`, `127.0.0.1` and `::1` direct, and `NODE_USE_ENV_PROXY=1` makes Node's `fetch` and `http` modules use the proxy. The same port speaks SOCKS5 by host name, with the secret as the password. A tool that ignores all of these cannot connect: it fails closed.

## Clients that need more than a proxy variable

### JVM programs

A JVM reads none of the proxy variables and has no setting for a proxy's password. Wicket names a small agent in `JAVA_TOOL_OPTIONS`, and every JVM of the run loads it before the program starts. The agent takes the proxy's address and login from `HTTPS_PROXY`, sets the JVM's proxy properties, and answers the proxy's request for a login. Where the run adds certificates, it also builds a trust store from the JVM's own authorities and the added ones (see [certificates](#certificates)) and sets `javax.net.ssl.trustStore`. A property you pass with `-D` is left alone.

This covers the JDK's classic client (`HttpURLConnection`), which Gradle's wrapper and many libraries use, and tools that read `https.proxyUser` and `https.proxyPassword`. A program that builds a `java.net.http.HttpClient` with default settings gets the proxy and not its login, and is answered `407`: such a client takes a login only from its own author. Each JVM prints one line, `Picked up JAVA_TOOL_OPTIONS`, on its standard error.

### Maven

Maven takes its proxy from its own settings file and from nowhere else, so the run's private home gets a `~/.m2/settings.xml` that names the proxy. A settings file of your own, passed with `-s`, takes its place, and then has to name the proxy itself. Gradle and Maven both fetch from Maven Central this way with no setup, once the profile lists the repositories: see [builds that fetch dependencies](jvm.md#builds-that-fetch-dependencies).

### SSH and Git over SSH

SSH reads no proxy variable. Wicket sets `GIT_SSH_COMMAND` to an `ssh` command line whose `ProxyCommand` opens a tunnel through the proxy with the run's login, so Git reaches the hosts that the lists name with a port, such as `"github.com:22"` or `"*.corp.example:22"`. A refusal prints the proxy's reason ahead of what `ssh` says about a closed connection.

Git reads that variable, also when another tool runs Git. A plain `ssh`, `scp` or `rsync` started by the command does not read it and cannot connect. A script can run the same command line itself: `eval "$GIT_SSH_COMMAND" deploy@host.example uptime`, or `rsync -e "$GIT_SSH_COMMAND" …`.

The private home has no `~/.ssh`, so the command starts with neither keys nor known host keys. An agent keeps the key itself out of the sandbox. Name the agent's socket in the profile with `connect_unix`, pass `SSH_AUTH_SOCK`, and grant your `known_hosts`:

```toml
# ~/.config/wicket/policies/git_ssh.toml
allow_domains = ["github.com:22"]
connect_unix = ["/Users/me/.ssh/agent.sock"]    # the agent's socket, as a canonical path
```

```sh
wicket --policy git_ssh --apple-clt --git-write \
  --env SSH_AUTH_SOCK=/Users/me/.ssh/agent.sock \
  --read ~/.ssh/known_hosts --env KNOWN_HOSTS="$HOME/.ssh/known_hosts" -- \
  sh -c 'GIT_SSH_COMMAND="$GIT_SSH_COMMAND -o UserKnownHostsFile=$KNOWN_HOSTS" git fetch'
```

`--apple-clt` makes `/usr/bin/git` usable, and `--git-write` lets `git fetch` write into `.git`. While the run lasts, the command can use every key the agent holds, on the hosts the lists allow. The socket of the agent that macOS starts at login changes with each login, so a profile suits an agent with a fixed socket, such as one started with `ssh-agent -a`. To use a key file instead, grant it with `--read` and add `-i KEYFILE -o IdentitiesOnly=yes` to the command line; the key then enters the sandbox.

### Programs that can only connect

A program that can do no more than connect gets a Unix socket instead. Each entry that names one host and one port, such as `"db.example.net:5432"`, has a socket named `host:port` in the directory `WICKET_TUNNEL_DIR`, and whatever connects to it has a stream to that host. The sockets are made for the lists the run starts with.

## Certificates

Every run with a proxy gets a bundle of the root certificates this Mac trusts, named by `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO`, `PIP_CERT`, `AWS_CA_BUNDLE` and `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`. The system's own `curl` and `git` would otherwise ask the macOS trust service, which the sandbox keeps closed in such a run, and fall back to an older list under `/etc/ssl` that lacks authorities sites have since moved to. When the run adds certificates of its own, for [opened hosts](#opened-hosts-and-credentials) or from [`ca_files`](#company-networks), the bundle holds them too, and `NODE_EXTRA_CA_CERTS` and `WICKET_CA_FILE` name the added certificates alone, for Node and for the JVM agent, which come with public roots of their own.

A program that verifies certificates only through the macOS trust service cannot verify them in a run held to named hosts: that service fetches addresses a certificate names, from outside the sandbox, so it stays closed there. Go 1.27 and later read the bundle once told to, and Wicket sets `GODEBUG=x509sslcertoverrideplatform=1` for that. pip on Python 3.10 and later needs `--env PIP_USE_DEPRECATED=legacy-certs`; Wicket does not set it, because an older pip refuses the value. Programs built with an older Go, and .NET programs, work with `--network`, where the trust service is open, or with `--allow-trust-service`, which opens it in a run held to named hosts. With that switch a server the command reaches can make this Mac connect to an address of the server's choosing, outside the lists, by naming it in a certificate. The service checks against the system's authorities, so it does not accept the certificate of an opened host.

## Opened hosts and credentials

Two more fields make the proxy open the TLS of specific hosts, so it can act on each request. A host in either field is an **opened host**:

```toml
# ~/.config/wicket/policies/api.toml
allow_domains = ["api.example.com"]
read_only_domains = ["registry.example.org"]    # GET, HEAD and OPTIONS only

[credentials.API_TOKEN]                         # an environment variable name
hosts = ["api.example.com"]
```

For opened hosts Wicket creates a certificate authority for the run. Its key stays in the launcher's memory, and its certificate goes into the scratch directory and into the bundle. The proxy sends each request on over a new TLS connection that it verifies against the public roots. Hosts in neither field keep an unopened tunnel. A client that pins the server certificate cannot use an opened host.

A credential's real value is read from your environment and never enters the sandbox. The command sees a **stand-in**, `API_TOKEN=fake_value_…`. When the stand-in appears in a header or body of a request to one of the credential's hosts, the proxy writes the real value in its place. Sent to any other host, the stand-in stays as it is. A value the proxy cannot see, for example inside a compressed body, also goes out as the stand-in, so the request fails instead of leaking. A stand-in is also replaced inside `Authorization: Basic`, where Git and many APIs put a token next to a user name, and in the query string, where the real value is percent-encoded.

Responses are searched too: a real value that the host sends back, in a header or in the body, reaches the command as its stand-in again. For that the proxy asks such hosts for uncompressed responses. A response that arrives compressed anyway is not searched, and neither is a value shorter than 12 bytes.

## A credential with a secret inside it

Some values are only partly secret. A connection address holds a password between a user name and a host, and a program reads the rest of it. A signed token (JWT) is taken apart by the client before it is sent. For these, say which part is secret:

```toml
# ~/.config/wicket/policies/api.toml
allow_domains = ["api.example.com"]

[credentials.SERVICE_URL]
hosts = ["api.example.com"]

[credentials.ID_TOKEN]
hosts = ["api.example.com"]

[masks.SERVICE_URL]
extract = '://[^:/@]+:([^@]+)@'     # the first group is the secret part

[masks.ID_TOKEN]
jwt = true
claims = ["jti"]                    # the secret claims; the others are shown
```

With `extract`, the command sees the value with a stand-in in place of each part the pattern's first group matches, and everything else as it is: `https://svc:fake_value_…@api.example.com`. With `jwt`, it sees a token of the same form: the real header, the real claims except the ones you list, and a signature that verifies nowhere. Without `claims` it sees an empty token with a far expiry and nothing of the real one. In every case the proxy puts the real value back in a request to the credential's hosts. A pattern that matches nothing in the value, or a token without any of the named claims, stops the launch, because the value would otherwise be shown whole. A project file cannot carry `[masks]`: a mask decides what the command is shown.

## Headers a profile writes

A profile can set and remove headers on every request to a host, and remove headers from its responses:

```toml
# ~/.config/wicket/policies/api.toml
allow_domains = ["api.example.com"]

[credentials.API_TOKEN]
hosts = ["api.example.com"]

[headers."api.example.com"]
remove = ["Cookie"]
strip_response = ["Server"]

[headers."api.example.com".set]
X-Team = "payments"
Authorization = "Bearer {API_TOKEN}"
```

The proxy opens the host's TLS to do this. A value may name one of the profile's credentials in braces, and the credential must be one that goes to this host. The header then carries the real value to that host, and the command does not have to send it: a tool with no setting for a token is signed in all the same. Headers that frame a message or name its destination, such as `Host` and `Content-Length`, are the proxy's own and cannot be set or removed.

## Hosts refused, asked about, or changed while the command runs

Besides `allow_domains`, two settings decide about hosts: `deny_domains` and `ask`. They belong to the account, in a profile or under `[network]` in `~/.config/wicket/config.toml`, where they hold for every run.

```toml
# ~/.config/wicket/policies/web.toml
ask = "dialog"                        # or a program, see below

[deny_domains]
"pastebin.com" = "Company policy: use paste.corp.example"
"*.old.corp.example" = "retired, see the migration page"
"*:25" = ""
```

`deny_domains` refuses a host whatever else names it, and tells the command why: `wicket: egress to pastebin.com:443 is denied: Company policy: use paste.corp.example`. An agent that reads the line knows what to do instead. It can also be a plain list of names, without reasons. An entry without a port covers every port, `"*"` is every host, and `"*:25"` is one port everywhere.

`ask` decides a host that no list names. The command's connection waits while the question is put, once for each host of a run, and a yes lasts until the run ends. `"dialog"` shows a dialog on this Mac with the host, the command and the project. In place of `"dialog"`, `ask` can name a program as a list, such as `["/usr/local/bin/approve-host"]`. Wicket runs it outside the sandbox with `WICKET_ASK_HOST`, `WICKET_ASK_PORT`, `WICKET_ASK_COMMAND` and `WICKET_ASK_PROJECT` in its environment. Exit status 0 allows the host; otherwise the host is refused, and what the program printed is the reason the command is told. A dialog left unanswered for two minutes refuses the host, and so does a program that has not finished within two and a half minutes. A run asks about 32 hosts at most. `--ask` turns the dialog on for one run:

```sh
wicket --ask -- curl -sS https://api.example.com/health
```

A run that has someone to ask needs no profile: it starts with no host allowed, and each host is asked about. A host approved this way gets an unopened tunnel and no credential. Nothing is asked when something else decides the network:

- `--network` and `--offline` are followed as written.
- A rule in the account's settings that sets a network for the command is followed too, unless the command line says `--ask`, which overrides such a rule as `--network` does.
- A project file that turns the network off turns asking off as well.

`--ask` cannot be combined with `--network`, `--offline`, `--npm-registry-only`, `--strict-npm`, `--pnpm-cache` or `--yarn-cache`.

A program that starts Wicket can also send it new lists while the command runs, one JSON object per line on a descriptor it names with `--control-fd`:

```sh
mkfifo lists
wicket --control-fd 3 -- npm test 3< lists &
exec 4> lists                    # the run starts once a writer opens the channel
echo '{"allow_domains": ["registry.npmjs.org"]}' >&4
echo '{"deny_domains": {"pastebin.com": "use the company paste"}}' >&4
```

A line may carry both lists, as in `{"allow_domains": ["api.example.com"], "deny_domains": {"x.example.com": "why"}}`. A list that a line names replaces the run's list of that name, and the next connection is held to it. An open connection stays open. Wicket notes each change on standard error, such as `wicket: control: new lists (allow_domains: 1, deny_domains: as before)`. A line that does not parse is reported and changes nothing, and when the channel closes the run keeps its last lists. The command is started without the descriptor. Hosts with rules, credentials or header edits are fixed when the run starts. `--control-fd` cannot be combined with the same flags as `--ask`, and neither of the two can be combined with `--require-signed-policy`, which holds a run to what a signed profile says.

With `--network` the command connects by itself and no list applies.

## A decider of your own

`ask` decides a host. A program of yours can decide more: each request the proxy reads, by its method, path and headers, and what the request carries when it leaves. Give the run one end of a socket with `--decider-fd`, and the proxy puts its questions on it in the decider protocol of sandbox-runtime's `srt-proxy`, version 1. [examples/decider.py](../examples/decider.py) is a complete decider in Python that starts Wicket itself; a program written in Rust can [embed Wicket](library.md) and decide in the same process.

The decider is asked about:

- **a connection to a host that no list names**, when its hello says it wants those (`"connections": true`): the question has the method `CONNECT` and an empty path, and an allow opens a tunnel for that one connection;
- **each request the proxy reads**: plain HTTP, and the requests inside TLS the proxy opens, which are those to hosts with rules, credentials, header edits or `read_only_domains`. A tunnel the proxy does not open carries requests it cannot see, so for such a host the decider decides the connection and no more.

What the profile refuses never reaches the decider: `deny_domains` and request rules come first. The decider sees a request after the profile's header edits, with stand-ins where the account's credentials go, never their real values. TRACE and TRACK are refused before it is asked, because their answer repeats the request.

The protocol, briefly. Each message is a frame: a 4-byte big-endian length, then that many bytes of one JSON object, at most 1 MiB. Wicket speaks first, with `{"t": "hello", "proto": 1}`, and waits ten seconds for the decider's hello:

```json
{"t": "hello", "proto": 1, "allowedDomains": ["api.github.com"], "deniedDomains": [], "connections": true, "timeoutMs": 60000}
```

The lists in the hello replace the run's lists, as a line on `--control-fd` does. A list it leaves out stays as the profile and the account made it. Then each question is a `req` frame:

```json
{"t": "req", "id": 7, "method": "POST", "host": "api.github.com", "port": 443, "hostHeader": "api.github.com", "sni": "api.github.com", "path": "/repos/acme/app/issues", "query": "per_page=10", "headers": {"content-type": ["application/json"]}}
```

`path` and `query` are as the client spelled them, without dot segments or escapes resolved, and `headers` leaves out `Host` and the client's login to the proxy. The decider answers with a verdict for that `id`, in any order:

```json
{"t": "verdict", "id": 7, "action": "allow", "setHeaders": {"x-tenant": ["acme"]}, "removeHeaders": ["x-trace"], "cred": "github", "credential": "ghs_shortlived"}
{"t": "verdict", "id": 7, "action": "deny", "status": 451, "reason": "issues are filed by people"}
{"t": "verdict", "id": 7, "action": "need_body", "max": 65536}
```

- **allow** sends the request on, after removing `removeHeaders` and setting `setHeaders`. Names match whatever their case, with `-`, `_` and `.` as one character. Framing headers (`host`, `content-length`, `transfer-encoding`, `connection`, `upgrade`, `te`, `trailer`, `keep-alive`, `proxy-connection`) are neither set nor removed. A credential header is set only through `cred` and `credential`: every credential header the client sent (`authorization`, `proxy-authorization`, `cookie`, `x-api-key`) is removed, and the value goes as `Authorization: Bearer`. An echo of a credential of 12 bytes or more in the answer is covered by filler of its own length. Headers and credentials are refused on plain HTTP, where they would travel in the clear.
- **deny** answers the command with `status`, from 400 to 599, and the reason, which is also noted on standard error.
- **need_body** asks for the body first, at most `max` bytes. The proxy reads it and sends `{"t": "body", "id": 7, "data": "<base64>", "cut": true}`, with `cut` when there was more, and the decider answers that with an allow or a deny. The body goes on to the host whole. A GET, HEAD or OPTIONS request that has a body is refused rather than shown without it.

Wicket waits 30 seconds for a verdict, or what the hello's `timeoutMs` says (100 to 600 000), and then refuses the request with 503. A verdict that cannot be carried out, such as a status of 302 or a framing header to set, refuses its request with 502. A decider that sends something the protocol does not have, or closes its socket, is not asked again: for the rest of the run every connection and request that needs it is refused, and the command goes on with what the lists allow. The decider may send `{"t": "lists", "allowedDomains": [...], "deniedDomains": {...}}` at any time, and the lists are replaced as from its hello. A list that the proxy cannot take is reported and changes nothing.

Beside `srt-proxy`'s version 1, Wicket takes `connections`, `timeoutMs`, reasons in `deniedDomains` as an object, and `lists` messages; a decider written for `srt-proxy` needs none of them. Where the two differ: `srt-proxy` opens every tunnel, and Wicket opens only the hosts the profile acts for; and every decider credential goes as `Authorization: Bearer`, whatever `cred` names. The command is started without the descriptor. `--decider-fd` cannot be combined with the same flags as `--ask`, nor with `--require-signed-policy`.

## Decisions as events

`--events-fd FD` writes one JSON line to the descriptor for each decision the proxy makes, whoever made it:

```json
{"t": "connect", "host": "registry.npmjs.org", "port": 443, "allowed": true, "by": "list"}
{"t": "request", "host": "api.github.com", "port": 443, "method": "POST", "path": "/graphql", "allowed": false, "by": "decider", "reason": "POST api.github.com/graphql was refused by the decider: reads only"}
```

`by` says what decided: `list` or `rule` for the profile, `deny_list`, `unlisted` for a host that nothing names, `ask`, `decider`, `limit` when a run has asked about too many hosts, and `proxy` for a request the proxy refuses itself. The lines are written on a thread of their own; a reader that falls a few thousand lines behind loses lines rather than slowing the command, and the number lost is noted when the run ends. Credentials never appear in a line. At the end of a run on the command line Wicket also names the hosts it refused because no list named them.

## Request rules

`read_only_domains` decides by method. Where reading and writing differ by path, list the requests a host allows:

```toml
# ~/.config/wicket/policies/git_http.toml
[rules."git.example.com"]
allow = ["GET /**", "POST /**/git-upload-pack"]      # clone and fetch, no push
```

A rule is one or more methods separated by commas, or `*` for any method, then a path pattern, as in `GET,HEAD /repos/*/git/**`. In the pattern, `*` matches inside one segment and `**` matches any number of segments. A host with rules refuses everything else, and refuses paths that two parsers could read differently, such as `/a/../b` or an encoded slash. A WebSocket is a two-way channel, so a rule must name it: `"WEBSOCKET /events/**"`. On a host that only receives a credential, WebSocket works without a rule: the handshake gets the real value in its headers, subprotocol and query, and the messages after it pass unopened.

## HTTP/2 and gRPC

On an opened host, a client that speaks HTTP/2 keeps speaking it when the server does. The proxy asks the server first and offers the client HTTP/2 only if the server took it, so a request stays in one protocol from the client to the server. Everything said above about opened hosts holds for both protocols. Where the server has no HTTP/2 the client gets HTTP/1.1, as it would without the proxy.

That is what gRPC needs, so gRPC works on an opened host. A call is a `POST` to `/package.Service/Method`, and a rule can name it:

```toml
# ~/.config/wicket/policies/etcd.toml
[rules."etcd.corp.example"]
allow = ["POST /etcdserverpb.KV/Range", "POST /etcdserverpb.Watch/Watch"]

[credentials.ETCD_TOKEN]
hosts = ["etcd.corp.example"]
```

A stand-in in the metadata of a call, which travels as headers, is replaced by the real value. Inside a message nothing is replaced: a message states its own length, and a value of another length would break it. So a credential that a service takes inside a message, such as the password of a login call, cannot be masked. Obtain such a token with a program outside the sandbox instead (see [where credentials come from](#where-credentials-come-from)).

A real value in a response is hidden, as on any opened host. In headers and trailers it becomes its stand-in again. Inside a message it is covered by `*` of the same length. The proxy asks the server for uncompressed messages, and a message that arrives compressed anyway is not searched. Streams pass as they come, in both directions.

A call the proxy refuses ends with a gRPC status and the reason: `PERMISSION_DENIED` for a rule, `UNAVAILABLE` when the server cannot be reached. A refused request that is not gRPC gets an HTTP error instead.

A gRPC library finds the proxy in `https_proxy` and the certificate authority in `GRPC_DEFAULT_SSL_ROOTS_FILE_PATH`. The lab runs `@grpc/grpc-js` this way, with no setup in the client. A host listed in `allow_domains` alone keeps its unopened tunnel, and gRPC passes through that like any other TLS.

## Tokens issued while the command runs

A masked credential is known before the command starts. An OAuth access token is not: the command asks a token endpoint for it. Name the issuer, and the proxy keeps each token it hands out and gives the command a stand-in:

```toml
# ~/.config/wicket/policies/oauth.toml
allow_domains = ["login.example.com", "api.example.com"]

[credentials.CLIENT_SECRET]
hosts = ["login.example.com"]

[tokens."login.example.com"]
hosts = ["api.example.com"]        # where its tokens may be sent, besides the issuer
paths = ["/oauth/token"]           # optional: which responses hold tokens
```

The proxy reads JSON and form-encoded responses and replaces `access_token` and `refresh_token`, or the `fields` you list. A stand-in works toward the issuer and the listed hosts and nowhere else. A token inside any other kind of response, a gRPC message included, passes as it is. A client that reads the inside of a token, as some do with a JWT, cannot use a stand-in.

## Company networks

These settings describe a network that is not the open internet. They belong to the account: in a profile, or under `[network]` in `~/.config/wicket/config.toml`, where they hold for every run.

```toml
# ~/.config/wicket/policies/company.toml
allow_domains = ["git.corp.example", "api.corp.example"]
internal_domains = ["*.corp.example"]          # may resolve to private addresses
ca_files = ["/Library/Company/pki/ca.pem"]     # further certificate authorities
upstream_proxy = "proxy.corp.example:3128"     # everything else leaves through it
upstream_proxy_auth_env = "CORP_PROXY_AUTH"    # holds user:password

[resolve]
"db.corp.example" = "127.0.0.1:15432"          # a forwarded port keeps its name

[tunnels]                                      # a program that opens the way
"warehouse.corp.example" = ["/usr/local/bin/kubectl", "port-forward", "svc/warehouse", "{port}:5432"]

[client_certs."api.corp.example"]              # the launcher presents this certificate
cert = "/Library/Company/pki/laptop.pem"
key = "/Library/Company/pki/laptop.key"
```

By default a name must resolve to a public address, and loopback and link-local addresses are never accepted from DNS. `internal_domains` admits private address space for the names it lists. `resolve` pins a name to an address you choose, loopback included. With `upstream_proxy`, connections to names that are neither pinned nor internal go through the company's proxy, which resolves those names itself. The command's certificate bundle includes `ca_files`. A host with a client certificate has its TLS opened by the launcher, so the key never enters the sandbox; the host must also be allowed, or be a service's destination.

A tunnel is a program such as `kubectl port-forward`, `ssh -L` or a cloud provider's database proxy. The launcher starts it outside the sandbox when the host is first needed, with a free loopback port in place of `{port}`, starts it again if it stops answering, and stops it with the run.

Everything the launcher connects to follows these settings: the proxy and the services of a profile, and also the npm registry broker and the steps that fetch packages before an install. Under `[network]` in the account's settings they apply without any profile:

```toml
# ~/.config/wicket/config.toml
[network]
ca_files = ["/Library/Company/pki/ca.pem"]
upstream_proxy = "proxy.corp.example:3128"
upstream_proxy_auth_env = "CORP_PROXY_AUTH"
```

A profile's own settings are laid over these.

## Where credentials come from

A credential name is looked up in the launcher's environment. To take it from a secrets manager or a token issuer instead, give the name a program:

```toml
# ~/.config/wicket/policies/api.toml
allow_domains = ["api.example.com"]

[credentials.API_TOKEN]
hosts = ["api.example.com"]

[secrets.API_TOKEN]
command = ["/opt/homebrew/bin/vault", "kv", "get", "-field=token", "secret/app"]
```

The program runs outside the sandbox, without a shell, when the run starts, and its output is the value. This works for every place a profile names a credential: `[credentials]`, a service's `password_env`, `upstream_proxy_auth_env`, and a registry's `token_env`. `[secrets]` can also sit in the account's settings, for every profile.

A value that changes while a long run lasts needs a lifetime:

```toml
# ~/.config/wicket/config.toml
[secrets.API_TOKEN]
command = ["/opt/homebrew/bin/vault", "kv", "get", "-field=token", "secret/app"]
ttl_seconds = 900
```

When that time has passed, the program is run again in the background, and the next request or connection uses the new value. The sandboxed command keeps its stand-in throughout. AWS keys from a program are renewed by themselves before the `Expiration` the program prints.

## Databases and caches without their passwords

A service can sign in for the command, so the password never enters the sandbox:

```toml
# ~/.config/wicket/policies/backend.toml
[services.db]
kind = "postgres"
to = "db.corp.example:5432"
user = "app"
password_env = "APP_DB_PASSWORD"     # read outside the sandbox
databases = ["appdb"]                # optional
client_env = true                    # export PGHOST, PGPORT, PGUSER, PGDATABASE, DATABASE_URL

[services.cache]
kind = "redis"
to = "cache.corp.example:6380"
user = "app"
password_env = "CACHE_PASSWORD"
client_env = true                    # export REDIS_URL
```

The command connects to a Unix socket that belongs to its run and is asked for no password there. The launcher connects to the real server and signs in. Every service also exports `WICKET_SERVICE_<NAME>_URL`. A variable named in `password_env` is not forwarded into the sandbox, even when `--env` or `pass_env` lists it.

Every kind verifies the server the same way. By default the connection is TLS with a certificate checked against the public authorities and `ca_files`, for the host's name or for `server_name`. A server without TLS needs `tls = "disable"` in the service: the password then travels unprotected, so that is for a server on this machine or behind a tunnel.

Some clients cannot connect to a Unix socket: JDBC drivers, and many graphical tools. For them a service can listen on a loopback port:

```toml
# ~/.config/wicket/policies/backend.toml
[services.db]
kind = "postgres"
to = "db.corp.example:5432"
user = "app"
password_env = "APP_DB_PASSWORD"
listen = "tcp"                       # 127.0.0.1, on a port chosen for the run
client_env = true                    # also exports PGPASSWORD
```

Every process on the machine can reach a loopback port, so this one asks for a password. The password is made for the run and means nothing to the real server. The command finds it in `PGPASSWORD` and `DATABASE_URL`, or in `REDIS_URL`. A PostgreSQL client presents it by SCRAM-SHA-256 and a Redis client with `AUTH`. A client that does not present it learns nothing about the service, and no connection to the server is made for it. `WICKET_SERVICE_<NAME>` holds the address, `WICKET_SERVICE_<NAME>_URL` a URL with the password, and for PostgreSQL `WICKET_SERVICE_<NAME>_JDBC_URL` holds the form a JDBC driver takes. The sandbox lets the command connect to that port. The socket remains the default because it needs no password at all: use it where the client can.

A project cannot define such a service, because a definition names a credential and where it is shown. A project asks for one of the profile's services by name, in a request: `use_services = ["db"]`.

- **PostgreSQL.** The endpoint is one role and, with `databases`, the listed databases; replication connections are refused. After sign-in the bytes are relayed unread, so what the role may do is the database's decision: give a read-only service a read-only role. Query cancellation works, with a cancel key of the launcher's own.
- **Redis and Valkey.** Every command passes through the launcher for the whole connection, because a server's access control cannot restrict `AUTH`, `HELLO` or `RESET`. A login the client attempts is replaced by the service's own, and `RESET`, `MIGRATE`, cluster topology and Sentinel commands are refused. Which keys and commands the user may use is the server's decision.
- A service written as an address only, such as `api = "host:port"`, is a plain relay.

A `[client_certs]` entry for a service's host makes the launcher present that certificate there too.

## Requests signed with AWS keys

An AWS client signs each request with its secret key instead of sending it, so there is nothing to replace in transit:

```toml
# ~/.config/wicket/policies/aws.toml
allow_domains = ["*.amazonaws.com"]

[aws]
hosts = ["*.amazonaws.com"]
# command = ["/opt/homebrew/bin/aws", "configure", "export-credentials", "--format", "process"]
```

The command gets a stand-in `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` when the real identity has one. Its SDK signs with them. For the listed hosts the proxy checks that signature and then signs the request again with the real keys. It takes them from your environment, or from `command`, a program that prints them in the `credential_process` format. A request it cannot reproduce exactly is refused and nothing is signed. Requests to other hosts keep their useless signature.

This covers Signature Version 4 in the `Authorization` header. Presigned URLs, uploads whose chunks are signed one by one, and SigV4A are refused with a message. A body without a declared digest is held in memory to be hashed, up to 16 MiB. A server's error response is not filtered and can name the real access key ID, which is an identifier, not a secret.
