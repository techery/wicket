# The lab: a company network in containers

Wicket's sandbox runs on macOS, and what it protects against lives in the
network: internal hosts, a forward proxy, private certificate authorities,
databases and credentials. The lab puts that side in Docker so every scenario
can be tested on one machine without a real company network. Only the sandbox
and the client under test run on the Mac.

```sh
python3 lab/lab.py up data      # start everything and print a description
cargo test lab_end_to_end -- --ignored --nocapture
python3 lab/lab.py down         # remove the containers
```

`up` prints JSON: the forward proxy's address and login, the forwarded ports,
the certificate authority, and the seeded accounts. Tests read it through
`lab.info()`. Generated keys and passwords live in `lab/.state/`, which Git
ignores. The Compose project is named `wicket-lab` and publishes only
loopback ports that Docker chooses, so it does not collide with other stacks.

## What each piece stands for

| Service | Image | Stands for |
| --- | --- | --- |
| `proxy` | Squid | The organisation's forward proxy: login required, `CONNECT` only to port 443, internal names resolved by the proxy. |
| `forward` | Python | `ssh -L` or `kubectl port-forward`: one internal service on a loopback port, keeping its name and certificate. |
| `git` | Gitea | Git hosting with an HTTP API, personal access tokens and Git over HTTPS. |
| `api` | Python | Any HTTP API. It records what it receives, so a test can see exactly what left the sandbox. Also a WebSocket echo. |
| `login` | Python | The same API as a token issuer, as an OAuth server is: it hands out tokens to a client that knows the client secret. |
| `mtls` | Python | The same API behind mutual TLS, as an internal service or a Kubernetes API server would be. |
| `db` | PostgreSQL 18 | A database with password (SCRAM) logins over TLS, an application role and a read-only role. |
| `cache` | Redis 7.2 | A cache with access-control users, the default user switched off, with and without TLS. |
| `s3` | SeaweedFS | An S3-compatible object store that checks AWS signatures, so the credential is a key that signs. Also answers a few IAM calls. |
| `etcd` | etcd 3.6 | A service whose API is gRPC over TLS, with accounts and roles. A call carries its token as metadata, and a login yields the token. |
| `vault` | Vault (dev mode) | The secrets manager where a team's credentials live. |

All services sit on a Docker network with no route out and nothing published.
The host reaches them the two ways a developer machine reaches a company
network: through the forward proxy, or through a forwarded port. `db`, `cache`,
`s3`, `etcd` and `vault` start with the `data` profile.

One certificate authority signs every server certificate and a client
certificate for the "developer's machine". Server certificates name
`<service>.corp.test`.

## What the scenarios cover

`tests/lab.py` writes an account profile per scenario, runs a real client
inside the sandbox, and checks both what the client saw and what the service
received. Besides what each scenario asserts, the output of every run is
searched for every credential the lab holds.

| Scenario | Element under test |
| --- | --- |
| `forward_proxy` | Everything leaves through the authenticated proxy; a private authority is trusted for named hosts; plain HTTP keeps its absolute form. |
| `masked_token_through_proxy` | The launcher opens a host's TLS, replaces a stand-in with the real token, and verifies the internal certificate itself. |
| `git_over_https` | A token inside `Authorization: Basic`; request rules that tell a fetch from a push by path. |
| `websocket` | A WebSocket handshake with masked values in a header, a subprotocol and the query; rules that must name the upgrade. |
| `client_certificate` | The launcher identifies itself with a certificate whose key the command cannot read. |
| `secret_from_a_manager` | A credential fetched by a command outside the sandbox, here from Vault. |
| `rotated_secret` | A credential with a lifetime: replaced in Vault while a run lasts, and the run's later requests carry the new value. |
| `issued_tokens` | A token obtained during the run reaches the command as a stand-in that works toward the hosts the profile names. |
| `postgres` | The launcher signs in to the database; `pg` in the sandbox holds no password. One role and one database per endpoint, a read-only role, a role that needs a client certificate, a password taken from Vault. |
| `redis` | The launcher signs in and stays in the command stream; `ioredis` in the sandbox cannot become another user even with that user's password. |
| `aws_signing` | The AWS SDK and `curl --aws-sigv4` sign with a stand-in key pair and the launcher signs again with the real one. Request rules on top, and keys issued by a command. |
| `http2` | `curl` keeps HTTP/2 through an opened host whose server speaks it, with a masked token, and gets HTTP/1.1 where the server has no HTTP/2. |
| `grpc` | `@grpc/grpc-js` against etcd: the token of each call replaced in its metadata, rules that name methods, a refusal as a gRPC status, and a watch stream that reports a change while it is open. The token comes from a login outside the sandbox. |
| `service_ports` | PostgreSQL and Redis on loopback ports for clients without socket support: `pg`, `psql` and `ioredis` sign in with the run's password, and a process outside the sandbox that lacks it is turned away, even with the server's real password. |
| `tunnel_program` | A host reached through a program the launcher starts and stops, standing for `kubectl port-forward`. |
| `ssh_through_the_socket` | Real `ssh` and `git` through the proxy, up to the server's own "permission denied". A host that is not listed, and one that is refused, fail with the proxy's reason. A pattern with the port covers SSH. |
| `other_runs_and_other_users` | Another local process, and another sandboxed run with general network access, cannot use a run's proxy. |
| `forwarded_port` | An internal name pinned to a loopback port. |
| `internal_name` | A name that resolves into private address space. Needs a runtime that gives containers such names (OrbStack does). |
| `refused_and_asked` | A listed host that the account refuses, with its reason. A host in no list is asked about once, by a program, and its answer and reason reach the command. The same from the account's settings for a run without a profile. |
| `live_lists` | Lists of hosts sent on `--control-fd` while `curl` retries: a host opens, then closes with a reason. A line that is no list changes nothing. A run without a profile gets its only hosts this way. |
| `header_edits` | Headers a profile sets and removes on a host, one of them carrying a credential the command never sent, and a header stripped from the answer. |
| `partial_masks` | An address with a password inside it, used by `curl` against the forge, and a signed token whose secret claim is masked while the rest stays readable. |
| `jvm_through_the_proxy` | Java's `HttpURLConnection` through the proxy with the run's login and certificates, to an unopened and an opened host. Prints what `java.net.http` does with default settings. Needs a JDK (`WICKET_TEST_JDK`). |

To run some scenarios alone, name them:

```sh
WICKET_LAB_ONLY=grpc,http2 cargo test lab_end_to_end -- --ignored --nocapture
```

The database crates have their own tests against the lab's servers, at the
protocol level and without the sandbox:

```sh
cargo test -p wicket-service-postgres -p wicket-service-redis -- --ignored
```

After changing how a service is initialised (`db/init.sh`, the Redis users),
run `lab.py down` and `up` again: `down` also removes the data volumes.

## Adding a piece

Prefer a real product in a container when its protocol is the point
(PostgreSQL, Redis, Git). Use the reporting `api` when only the mechanics
matter (a header, a method, a token exchange): one generic API covers every
service that is "just HTTP". Add a new mock only for behaviour neither offers.

1. Add the service to `compose.yaml` on the `corp` network with an alias under
   `corp.test`, and a health check.
2. If it needs a certificate, add its name to `SERVICES` in `lab.py`.
3. Seed it in `lab.py` and expose what tests need through `info()`.
4. To reach it from the host, add a port to `forward`.
