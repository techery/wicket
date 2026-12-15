//! Where the launcher may connect on a command's behalf, and whom it trusts
//! there.
//!
//! A sandboxed command names a destination; the launcher makes the
//! connection. By default a name must resolve to a public address, so a DNS
//! answer cannot turn the launcher into a client of the local network. A
//! profile widens that in three explicit ways, which together describe a
//! company network:
//!
//! * `resolve` pins a name to an address, such as a port forwarded to an
//!   internal service. The name keeps its TLS identity.
//! * `internal_domains` lets names resolve into private address space.
//! * `upstream_proxy` sends everything else through the organisation's
//!   forward proxy, which then does the name resolution.
//!
//! `ca_files` adds certificate authorities to the public roots, the ones
//! this Mac trusts, for the connections the launcher verifies itself.
use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock, PoisonError},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, lookup_host},
    time::timeout,
};
use tokio_rustls::{
    TlsConnector,
    rustls::{
        ClientConfig, RootCertStore,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    },
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a tunnel's program may take to open its port.
const TUNNEL_READY: Duration = Duration::from_secs(30);
/// Where a tunnel's program finds the port it is to listen on.
const PORT_PLACEHOLDER: &str = "{port}";

/// A DNS host name: dot-separated labels of letters, digits and inner hyphens.
pub fn hostname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|p| {
            !p.is_empty()
                && p.len() <= 63
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Lowercase, without one trailing dot. Anything that is not a plain DNS
/// name, including every spelling of an IP address, has no canonical form.
pub fn canonical_host(host: &str) -> Option<String> {
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    (hostname(&host) && host.parse::<IpAddr>().is_err() && host.contains('.')).then_some(host)
}

/// Globally routable unicast space. A local DNS override must not turn the
/// launcher into a client of the loopback interface or the local network.
pub fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || a == 0
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 198 && (b == 18 || b == 19))
                || (a == 192 && ((b == 0 && c == 0) || (b == 88 && c == 99))))
        }
        IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            (0x2000..=0x3fff).contains(&a)
                && a != 0x2002
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
                && a != 0x3fff
        }
    }
}

/// Address space an organisation numbers its own hosts from: RFC 1918,
/// carrier-grade NAT (overlay networks) and IPv6 unique local addresses.
/// Loopback and link-local stay out: this machine's own services and the
/// cloud metadata address are never "internal hosts".
pub fn internal_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            ip.is_private() || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(ip) => ip.segments()[0] & 0xfe00 == 0xfc00,
    }
}

/// `example.com`, `*.example.com`, either with `:port`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostRule {
    subdomains: bool,
    host: String,
    port: Option<u16>,
}

impl HostRule {
    /// A bare top-level name, a wildcard over a top-level domain and an IP
    /// literal are refused.
    pub fn parse(entry: &str) -> Option<Self> {
        let (name, port) = match entry.rsplit_once(':') {
            Some((name, port)) => {
                let valid = !port.is_empty()
                    && !port.starts_with('0')
                    && port.bytes().all(|b| b.is_ascii_digit());
                (name, Some(port.parse::<u16>().ok().filter(|_| valid)?))
            }
            None => (entry, None),
        };
        let (subdomains, host) = match name.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, name),
        };
        let named_tld = host
            .rsplit('.')
            .next()
            .is_some_and(|tld| tld.bytes().any(|b| b.is_ascii_alphabetic()));
        (hostname(host) && host.contains('.') && named_tld && host == host.to_ascii_lowercase())
            .then(|| Self {
                subdomains,
                host: host.to_owned(),
                port,
            })
    }

    pub fn has_port(&self) -> bool {
        self.port.is_some()
    }

    fn names(&self, host: &str) -> bool {
        if self.subdomains {
            host.strip_suffix(self.host.as_str())
                .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
        } else {
            host == self.host
        }
    }

    /// A rule without a port stands for `default_port`.
    pub fn matches(&self, host: &str, port: u16, default_port: u16) -> bool {
        self.port.unwrap_or(default_port) == port && self.names(host)
    }

    /// Whether this rule names every host that `other` names, on the same
    /// port.
    pub fn covers(&self, other: &HostRule, default_port: u16) -> bool {
        self.port.unwrap_or(default_port) == other.port.unwrap_or(default_port)
            && match (self.subdomains, other.subdomains) {
                (false, false) => self.host == other.host,
                (false, true) => false,
                (true, false) => self.names(&other.host),
                (true, true) => self.host == other.host || self.names(&other.host),
            }
    }
}

pub fn permitted(rules: &[HostRule], host: &str, port: u16, default_port: u16) -> bool {
    rules.iter().any(|r| r.matches(host, port, default_port))
}

// The public certificate authorities, as text and as a verifier's store.
// Both come from one reading, so the launcher and the tools of a run trust
// the same ones, and the reading is done once for the whole process.
struct SystemRoots {
    pem: String,
    store: Arc<RootCertStore>,
}

fn system_roots() -> Result<&'static SystemRoots> {
    static ROOTS: OnceLock<Result<SystemRoots, String>> = OnceLock::new();
    ROOTS
        .get_or_init(|| read_system_roots().map_err(|error| format!("{error:#}")))
        .as_ref()
        .map_err(|reason| anyhow::anyhow!("{reason}"))
}

// They are the roots this Mac itself trusts, read from its own store: what
// its tools would be told by the trust service, which is closed to a run
// held to named hosts. The file under /etc/ssl is an older list, without
// authorities that sites have since moved to, and is the fallback.
fn read_system_roots() -> Result<SystemRoots> {
    const STORE: &str = "/System/Library/Keychains/SystemRootCertificates.keychain";
    const FALLBACK: &str = "/private/etc/ssl/cert.pem";
    let listed = std::process::Command::new("/usr/bin/security")
        .args(["find-certificate", "-a", "-p", STORE])
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output();
    let listed = match listed {
        Ok(listed) if listed.status.success() => String::from_utf8(listed.stdout).ok(),
        _ => None,
    }
    .filter(|roots| roots.contains("-----BEGIN CERTIFICATE-----"));
    let (source, pem) = match listed {
        Some(pem) => (STORE, pem),
        None => (
            FALLBACK,
            std::fs::read_to_string(FALLBACK).unwrap_or_default(),
        ),
    };
    let store =
        trust_anchors(&pem).with_context(|| format!("the certificate authorities in {source}"))?;
    Ok(SystemRoots {
        pem,
        store: Arc::new(store),
    })
}

// A certificate that does not parse as a trust anchor is left out, and the
// others still count. Without any, no server could be verified.
fn trust_anchors(pem: &str) -> Result<RootCertStore> {
    let mut store = RootCertStore::empty();
    store.add_parsable_certificates(
        CertificateDer::pem_slice_iter(pem.as_bytes()).filter_map(Result::ok),
    );
    ensure!(!store.is_empty(), "no usable certificate authority");
    Ok(store)
}

/// The public certificate authorities as PEM, for tools that verify
/// against one file.
pub fn public_roots() -> Result<&'static str> {
    Ok(&system_roots()?.pem)
}

/// A verifier that trusts the public certificate authorities only.
pub fn public_tls() -> Result<TlsConnector> {
    Ok(TlsConnector::from(Arc::new(
        ClientConfig::builder()
            .with_root_certificates(system_roots()?.store.clone())
            .with_no_client_auth(),
    )))
}

/// How the network this machine sits in differs from the open internet.
#[derive(Clone, Debug, Default)]
pub struct Settings {
    /// Host name to `ip` or `ip:port`.
    pub resolve: BTreeMap<String, String>,
    /// Names that may resolve to private addresses.
    pub internal_domains: BTreeSet<String>,
    /// PEM files with further certificate authorities.
    pub ca_files: BTreeSet<PathBuf>,
    /// `host:port` of an HTTP forward proxy.
    pub upstream_proxy: Option<String>,
    /// Host to the certificate the launcher presents there.
    pub client_certs: BTreeMap<String, ClientCert>,
    /// Host to a program that opens a way to it: `kubectl port-forward`,
    /// `ssh -L`, a cloud provider's database proxy. The program listens on
    /// the loopback port it is given in place of `{port}`.
    pub tunnels: BTreeMap<String, Vec<String>>,
}

/// `user:password` for the forward proxy, asked for when it is needed. It is
/// never part of a profile: the launcher holds it.
pub type ProxyLogin = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// PEM files with a certificate chain and its private key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientCert {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pinned {
    ip: IpAddr,
    port: Option<u16>,
}

fn pinned(value: &str) -> Option<Pinned> {
    if let Ok(address) = value.parse::<SocketAddr>() {
        return (address.port() > 0).then_some(Pinned {
            ip: address.ip(),
            port: Some(address.port()),
        });
    }
    let ip = value.parse::<IpAddr>().ok()?;
    Some(Pinned { ip, port: None })
}

fn authority(value: &str) -> Option<(&str, u16)> {
    let (host, port) = value.rsplit_once(':')?;
    let port = port.parse::<u16>().ok().filter(|p| *p > 0)?;
    (hostname(host) || host.parse::<IpAddr>().is_ok()).then_some((host, port))
}

impl Settings {
    pub fn is_default(&self) -> bool {
        self.resolve.is_empty()
            && self.internal_domains.is_empty()
            && self.ca_files.is_empty()
            && self.upstream_proxy.is_none()
            && self.client_certs.is_empty()
            && self.tunnels.is_empty()
    }

    /// Checks the forms only. Files are read when the network is built.
    pub fn validate(&self) -> Result<()> {
        for (name, address) in &self.resolve {
            ensure!(
                canonical_host(name).as_deref() == Some(name.as_str()) && pinned(address).is_some(),
                "resolve maps a lowercase host name to an address or address:port, not {name:?} to {address:?}"
            );
        }
        for entry in &self.internal_domains {
            ensure!(
                HostRule::parse(entry).is_some_and(|rule| !rule.has_port()),
                "invalid internal_domains entry {entry:?}; name a host such as \"git.corp.example\" or \"*.corp.example\""
            );
        }
        for file in &self.ca_files {
            ensure!(
                file.is_absolute(),
                "ca_files takes absolute paths: {file:?}"
            );
        }
        if let Some(proxy) = &self.upstream_proxy {
            ensure!(
                authority(proxy).is_some(),
                "upstream_proxy is host:port, not {proxy:?}"
            );
        }
        for (host, files) in &self.client_certs {
            ensure!(
                HostRule::parse(host).is_some_and(|rule| !rule.has_port())
                    && files.cert.is_absolute()
                    && files.key.is_absolute(),
                "client_certs maps a host name to absolute cert and key paths: {host:?}"
            );
        }
        for (host, command) in &self.tunnels {
            let ports = command
                .iter()
                .skip(1)
                .map(|arg| arg.matches(PORT_PLACEHOLDER).count())
                .sum::<usize>();
            ensure!(
                canonical_host(host).as_deref() == Some(host.as_str())
                    && command
                        .first()
                        .is_some_and(|program| Path::new(program).is_absolute())
                    && command.len() <= 32
                    && command.iter().all(|arg| !arg.contains('\0'))
                    && ports == 1,
                "tunnels maps a lowercase host name to a command: the absolute path of a program and arguments, one of which contains {{port}}: {host:?}"
            );
            ensure!(
                !self.resolve.contains_key(host),
                "{host:?} has both a tunnel and a resolve entry"
            );
        }
        Ok(())
    }
}

struct Parent {
    host: String,
    port: u16,
    login: Option<ProxyLogin>,
}

// A program that forwards a loopback port to one host, started when the
// host is first dialed and stopped with the run. Such programs give up now
// and then, so one that no longer answers is started again.
struct Tunnel {
    command: Vec<String>,
    // The port of the program that is running, if one is.
    port: tokio::sync::Mutex<Option<u16>>,
    program: Mutex<Option<std::process::Child>>,
}

impl Tunnel {
    // Start the program on a free port and wait until that port answers.
    async fn open(&self, host: &str) -> Result<u16, String> {
        // The port is free now and is handed to the program at once.
        let port = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .and_then(|socket| socket.local_addr())
            .map_err(|error| format!("no free port for the tunnel to {host}: {error}"))?
            .port();
        let arguments = self.command[1..]
            .iter()
            .map(|arg| arg.replace(PORT_PLACEHOLDER, &port.to_string()));
        use std::os::unix::process::CommandExt;
        let mut command = std::process::Command::new(&self.command[0]);
        command
            .args(arguments)
            .current_dir("/")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            // Its own group, so the whole of it can be stopped.
            .process_group(0);
        let child = command
            .spawn()
            .map_err(|error| format!("cannot start the tunnel to {host}: {error}"))?;
        *self.program.lock().unwrap_or_else(PoisonError::into_inner) = Some(child);
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let started = tokio::time::Instant::now();
        while started.elapsed() < TUNNEL_READY {
            if TcpStream::connect(address).await.is_ok() {
                return Ok(port);
            }
            let exited = self
                .program
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .as_mut()
                .and_then(|child| child.try_wait().ok().flatten());
            if let Some(status) = exited {
                return Err(format!("the tunnel to {host} ended at once ({status})"));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Err(format!(
            "the tunnel to {host} did not open its port within {} seconds",
            TUNNEL_READY.as_secs()
        ))
    }
}

impl Tunnel {
    // Stop the program and whatever it started.
    fn stop(&self) {
        let child = self
            .program
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(mut child) = child else {
            return;
        };
        use nix::{sys::signal, unistd::Pid};
        let group = i32::try_from(child.id()).ok().map(Pid::from_raw);
        let stop = |how| group.map(|group| signal::killpg(group, how));
        let _ = stop(signal::Signal::SIGTERM);
        for _ in 0..50 {
            if matches!(child.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = stop(signal::Signal::SIGKILL);
        let _ = child.wait();
    }

    // A connection through the tunnel, starting its program if none runs
    // or the one that ran has stopped answering.
    async fn connect(&self, host: &str) -> Result<TcpStream> {
        let mut port = self.port.lock().await;
        if let Some(open) = *port {
            let address = SocketAddr::from((Ipv4Addr::LOCALHOST, open));
            if let Ok(stream) = TcpStream::connect(address).await {
                return Ok(stream);
            }
            *port = None;
            self.stop();
        }
        let opened = self.open(host).await.map_err(|reason| {
            self.stop();
            anyhow::anyhow!("{reason}")
        })?;
        *port = Some(opened);
        Network::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, opened))).await
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The compiled settings: resolution, routing and trust for one run.
pub struct Network {
    resolve: BTreeMap<String, Pinned>,
    internal: Vec<HostRule>,
    parent: Option<Parent>,
    tunnels: BTreeMap<String, Tunnel>,
    tls: TlsConnector,
    // Hosts where the launcher identifies itself with a certificate.
    identities: Vec<(HostRule, TlsConnector)>,
    extra_roots: String,
}

fn pem(certificate: &CertificateDer<'_>) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(certificate.as_ref());
    let mut text = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        text.push_str(&String::from_utf8_lossy(line));
        text.push('\n');
    }
    text.push_str("-----END CERTIFICATE-----\n");
    text
}

impl Network {
    /// The open internet: public addresses, public certificate authorities.
    pub fn public() -> Result<Self> {
        Ok(Self {
            resolve: BTreeMap::new(),
            internal: Vec::new(),
            parent: None,
            tunnels: BTreeMap::new(),
            tls: public_tls()?,
            identities: Vec::new(),
            extra_roots: String::new(),
        })
    }

    pub fn new(settings: &Settings) -> Result<Self> {
        settings.validate()?;
        let mut roots = RootCertStore::clone(&system_roots()?.store);
        let mut extra_roots = String::new();
        for file in &settings.ca_files {
            let mut found = 0;
            for certificate in CertificateDer::pem_file_iter(file)
                .with_context(|| format!("read certificate authorities from {file:?}"))?
            {
                let certificate = certificate?;
                // Only certificates leave the file: a combined PEM may also
                // hold a private key.
                extra_roots.push_str(&pem(&certificate));
                roots
                    .add(certificate)
                    .with_context(|| format!("certificate authority in {file:?}"))?;
                found += 1;
            }
            ensure!(found > 0, "no certificate in {file:?}");
        }
        let mut identities = Vec::new();
        for (host, files) in &settings.client_certs {
            let chain = CertificateDer::pem_file_iter(&files.cert)
                .with_context(|| format!("read the client certificate {:?}", files.cert))?
                .collect::<Result<Vec<_>, _>>()?;
            ensure!(!chain.is_empty(), "no certificate in {:?}", files.cert);
            let key = PrivateKeyDer::from_pem_file(&files.key)
                .with_context(|| format!("read the client key {:?}", files.key))?;
            let config = ClientConfig::builder()
                .with_root_certificates(roots.clone())
                .with_client_auth_cert(chain, key)
                .with_context(|| format!("client certificate for {host}"))?;
            let rule = HostRule::parse(host).context("client certificate host")?;
            identities.push((rule, TlsConnector::from(Arc::new(config))));
        }
        let parent = settings
            .upstream_proxy
            .as_deref()
            .and_then(authority)
            .map(|(host, port)| Parent {
                host: host.to_owned(),
                port,
                login: None,
            });
        Ok(Self {
            resolve: settings
                .resolve
                .iter()
                .filter_map(|(name, address)| Some((name.clone(), pinned(address)?)))
                .collect(),
            internal: settings
                .internal_domains
                .iter()
                .filter_map(|entry| HostRule::parse(entry))
                .collect(),
            parent,
            tunnels: settings
                .tunnels
                .iter()
                .map(|(host, command)| {
                    let tunnel = Tunnel {
                        command: command.clone(),
                        port: tokio::sync::Mutex::new(None),
                        program: Mutex::new(None),
                    };
                    (host.clone(), tunnel)
                })
                .collect(),
            tls: TlsConnector::from(Arc::new(
                ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            )),
            identities,
            extra_roots,
        })
    }

    /// Verifies servers against the public roots and the profile's own.
    pub fn tls(&self) -> &TlsConnector {
        &self.tls
    }

    /// The verifier for `host`, presenting the launcher's certificate where
    /// the profile gives it one. The private key stays in this process.
    pub fn tls_for(&self, host: &str) -> &TlsConnector {
        self.identities
            .iter()
            .find(|(rule, _)| rule.names(host))
            .map_or(&self.tls, |(_, connector)| connector)
    }

    /// Whether the launcher identifies itself to `host` with a certificate.
    pub fn presents_certificate(&self, host: &str) -> bool {
        self.identities.iter().any(|(rule, _)| rule.names(host))
    }

    /// Whether any host is given a client certificate.
    pub fn has_identities(&self) -> bool {
        !self.identities.is_empty()
    }

    /// The profile's certificate authorities as PEM, for a client bundle.
    pub fn extra_roots(&self) -> &str {
        &self.extra_roots
    }

    fn internal(&self, host: &str) -> bool {
        self.internal.iter().any(|rule| rule.names(host))
    }

    /// Whether connections to `host` leave through the forward proxy. A
    /// pinned, tunnelled or internal name is reached directly.
    pub fn via_proxy(&self, host: &str) -> bool {
        self.parent.is_some()
            && !self.resolve.contains_key(host)
            && !self.tunnels.contains_key(host)
            && !self.internal(host)
    }

    /// Where the forward proxy's login comes from. It is asked each time a
    /// connection needs it, so a renewed password is used at once.
    pub fn with_proxy_login(mut self, login: ProxyLogin) -> Self {
        if let Some(parent) = &mut self.parent {
            parent.login = Some(login);
        }
        self
    }

    /// The header value that authenticates to the forward proxy.
    pub fn proxy_authorization(&self) -> Option<String> {
        let pair = self.parent.as_ref()?.login.as_ref()?()?;
        let encoded = base64::engine::general_purpose::STANDARD.encode(pair);
        Some(format!("Basic {encoded}"))
    }

    // A connection through the tunnel to `host`, if the settings give it one.
    async fn tunnelled(&self, host: &str) -> Option<Result<TcpStream>> {
        Some(self.tunnels.get(host)?.connect(host).await)
    }

    async fn connect(address: SocketAddr) -> Result<TcpStream> {
        timeout(CONNECT_TIMEOUT, TcpStream::connect(address))
            .await
            .ok()
            .and_then(Result::ok)
            .with_context(|| format!("cannot connect to {address}"))
    }

    /// A connection to the forward proxy itself. Its address is configured,
    /// so it is exempt from the public-address rule.
    pub async fn dial_proxy(&self) -> Result<TcpStream> {
        let parent = self.parent.as_ref().context("no upstream proxy")?;
        if let Some(pin) = self.resolve.get(&parent.host) {
            return Self::connect(SocketAddr::new(pin.ip, pin.port.unwrap_or(parent.port))).await;
        }
        for address in lookup_host((parent.host.as_str(), parent.port)).await? {
            if let Ok(stream) = Self::connect(address).await {
                return Ok(stream);
            }
        }
        bail!(
            "cannot reach the upstream proxy {}:{}",
            parent.host,
            parent.port
        )
    }

    // An opaque tunnel through the forward proxy. The proxy resolves `host`.
    async fn tunnel(&self, host: &str, port: u16) -> Result<TcpStream> {
        let mut stream = self.dial_proxy().await?;
        let mut request = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
        if let Some(value) = self.proxy_authorization() {
            request.push_str(&format!("Proxy-Authorization: {value}\r\n"));
        }
        request.push_str("\r\n");
        let answered = async {
            stream.write_all(request.as_bytes()).await?;
            // One byte at a time: nothing beyond the reply may be consumed,
            // because what follows belongs to the tunnel.
            let mut head = Vec::with_capacity(128);
            while !head.ends_with(b"\r\n\r\n") {
                ensure!(head.len() < 8192, "oversized reply from the upstream proxy");
                head.push(stream.read_u8().await?);
            }
            Ok(head)
        };
        let head = timeout(Duration::from_secs(15), answered)
            .await
            .context("the upstream proxy did not answer")??;
        let line = String::from_utf8_lossy(head.split(|b| *b == b'\r').next().unwrap_or_default())
            .into_owned();
        let mut parts = line.split(' ');
        let status = match (parts.next(), parts.next()) {
            (Some(version), Some(status)) if version.starts_with("HTTP/1.") => status,
            _ => bail!("unexpected reply from the upstream proxy"),
        };
        match status {
            "200" => Ok(stream),
            "407" => bail!("the upstream proxy requires authentication for {host}:{port}"),
            other => bail!("the upstream proxy answered {other} for {host}:{port}"),
        }
    }

    /// Connect to a destination a profile names outright, such as a
    /// service's `to`. An address or `localhost` written there is the grant
    /// itself. A name is reached like any other: by its pin or tunnel,
    /// through the forward proxy, or at a public address, and at a private
    /// one only if the profile calls the name internal.
    pub async fn dial_named(&self, host: &str, port: u16) -> Result<TcpStream> {
        let literal = match host {
            "localhost" => Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            _ => host.parse().ok(),
        };
        match literal {
            Some(ip) if !self.resolve.contains_key(host) => {
                Self::connect(SocketAddr::new(ip, port)).await
            }
            _ => self.dial(host, port).await,
        }
    }

    /// Connect to `host:port` the way this network reaches it. The address
    /// that passed the check is the address dialed.
    pub async fn dial(&self, host: &str, port: u16) -> Result<TcpStream> {
        if let Some(pin) = self.resolve.get(host) {
            return Self::connect(SocketAddr::new(pin.ip, pin.port.unwrap_or(port))).await;
        }
        if let Some(stream) = self.tunnelled(host).await {
            return stream;
        }
        if self.via_proxy(host) {
            return self.tunnel(host, port).await;
        }
        let internal = self.internal(host);
        let addresses: Vec<SocketAddr> = lookup_host((host, port))
            .await?
            .filter(|a| public_ip(a.ip()) || (internal && internal_ip(a.ip())))
            .collect();
        ensure!(
            !addresses.is_empty(),
            "{host} has no {} address",
            if internal { "usable" } else { "public" }
        );
        for address in addresses {
            if let Ok(stream) = Self::connect(address).await {
                return Ok(stream);
            }
        }
        bail!("cannot connect to {host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn the_public_roots_are_read_once_and_the_verifier_trusts_the_same_ones() {
        let pem = public_roots().unwrap();
        assert!(pem.matches("-----BEGIN CERTIFICATE-----").count() > 50);
        assert!(std::ptr::eq(pem, public_roots().unwrap()));
        assert_eq!(
            system_roots().unwrap().store.len(),
            trust_anchors(pem).unwrap().len()
        );
    }

    #[test]
    fn a_certificate_that_is_no_trust_anchor_is_left_out_and_none_at_all_is_an_error() {
        let usable = CertificateDer::pem_slice_iter(public_roots().unwrap().as_bytes())
            .filter_map(Result::ok)
            .find(|certificate| RootCertStore::empty().add(certificate.clone()).is_ok())
            .unwrap();
        // Three zero bytes, and text that is not base64 at all.
        let broken = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let unreadable = "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
        let store = trust_anchors(&format!("{broken}{unreadable}{}", pem(&usable))).unwrap();
        assert_eq!(store.len(), 1);
        assert!(trust_anchors(&format!("{broken}{unreadable}")).is_err());
        assert!(trust_anchors("").is_err());
    }

    #[test]
    fn entries_name_a_host_or_its_subdomains_with_an_optional_port() {
        for entry in ["example.com", "*.example.com", "api.example.com:8443"] {
            assert!(HostRule::parse(entry).is_some(), "{entry}");
        }
        for entry in [
            "*",
            "*.com",
            "com",
            "localhost",
            "127.0.0.1",
            "10.0.0.1:80",
            "2130706433",
            "Example.com",
            "example.com:0",
            "example.com:080",
            "example.com:99999",
            "https://example.com",
            "example.com/path",
            "a*.example.com",
            "[::1]:443",
            "",
        ] {
            assert!(HostRule::parse(entry).is_none(), "{entry}");
        }
        let rules: Vec<HostRule> = ["example.com", "*.pkg.example.org", "db.example.net:5432"]
            .into_iter()
            .map(|e| HostRule::parse(e).unwrap())
            .collect();
        for (host, port, default, expected) in [
            ("example.com", 443, 443, true),
            ("example.com", 80, 80, true),
            ("example.com", 8443, 443, false),
            ("www.example.com", 443, 443, false),
            ("evilexample.com", 443, 443, false),
            ("a.pkg.example.org", 443, 443, true),
            ("a.b.pkg.example.org", 443, 443, true),
            ("pkg.example.org", 443, 443, false),
            ("xpkg.example.org", 443, 443, false),
            ("db.example.net", 5432, 443, true),
            ("db.example.net", 443, 443, false),
        ] {
            assert_eq!(
                permitted(&rules, host, port, default),
                expected,
                "{host}:{port}"
            );
        }
    }

    #[test]
    fn one_entry_covers_another_when_it_names_all_of_its_hosts() {
        let rule = |entry: &str| HostRule::parse(entry).unwrap();
        let covers = |outer: &str, inner: &str| rule(outer).covers(&rule(inner), 443);
        assert!(covers("api.example.com", "api.example.com"));
        assert!(covers("api.example.com", "api.example.com:443"));
        assert!(!covers("api.example.com", "api.example.com:8443"));
        assert!(!covers("api.example.com", "*.api.example.com"));
        assert!(!covers("api.example.com", "www.example.com"));
        assert!(covers("*.example.com", "api.example.com"));
        assert!(covers("*.example.com", "*.example.com"));
        assert!(covers("*.example.com", "*.eu.example.com"));
        assert!(covers("*.example.com:8443", "a.example.com:8443"));
        // The pattern is over subdomains, and the name itself is not one.
        assert!(!covers("*.example.com", "example.com"));
        assert!(!covers("*.eu.example.com", "*.example.com"));
        assert!(!covers("*.example.com", "badexample.com"));
    }

    #[test]
    fn address_classes_separate_public_internal_and_local() {
        for (address, public, internal) in [
            ("104.16.24.34", true, false),
            ("2606:4700::6810:1822", true, false),
            ("10.1.2.3", false, true),
            ("172.20.0.5", false, true),
            ("192.168.138.89", false, true),
            ("100.64.0.1", false, true),
            ("fd07:b51a:cc66::1", false, true),
            ("127.0.0.1", false, false),
            ("::1", false, false),
            ("169.254.169.254", false, false),
            ("fe80::1", false, false),
            ("::ffff:10.0.0.1", false, false),
            ("224.0.0.1", false, false),
            ("0.0.0.0", false, false),
        ] {
            let ip: IpAddr = address.parse().unwrap();
            assert_eq!(
                (public_ip(ip), internal_ip(ip)),
                (public, internal),
                "{address}"
            );
        }
    }

    #[test]
    fn settings_are_checked_for_form() {
        let ok = Settings {
            resolve: [
                ("git.corp.example".to_owned(), "127.0.0.1:8443".to_owned()),
                ("db.corp.example".to_owned(), "10.0.0.7".to_owned()),
                ("v6.corp.example".to_owned(), "[fd00::7]:5432".to_owned()),
            ]
            .into(),
            internal_domains: ["*.corp.example".to_owned()].into(),
            ca_files: ["/etc/corp/ca.pem".into()].into(),
            upstream_proxy: Some("proxy.corp.example:3128".into()),
            client_certs: [(
                "api.corp.example".to_owned(),
                ClientCert {
                    cert: "/etc/corp/laptop.pem".into(),
                    key: "/etc/corp/laptop.key".into(),
                },
            )]
            .into(),
            tunnels: [(
                "warehouse.corp.example".to_owned(),
                [
                    "/usr/local/bin/kubectl",
                    "port-forward",
                    "svc/db",
                    "{port}:5432",
                ]
                .map(String::from)
                .into(),
            )]
            .into(),
        };
        ok.validate().unwrap();
        assert!(Settings::default().is_default() && !ok.is_default());
        let tunnel = |s: &mut Settings, command: &[&str]| {
            let command = command.iter().map(|arg| (*arg).to_owned()).collect();
            s.tunnels.insert("warehouse.corp.example".into(), command);
        };
        let broken: [&dyn Fn(&mut Settings); 14] = [
            &|s| tunnel(s, &["kubectl", "port-forward", "{port}:5432"]),
            &|s| tunnel(s, &["/usr/local/bin/kubectl", "port-forward", "5432:5432"]),
            &|s| tunnel(s, &["/usr/local/bin/kubectl", "{port}", "{port}:5432"]),
            &|s| {
                let command = s.tunnels["warehouse.corp.example"].clone();
                s.tunnels.insert("Warehouse.corp.example".into(), command);
            },
            &|s| {
                s.resolve
                    .insert("warehouse.corp.example".into(), "127.0.0.1:15432".into());
            },
            &|s| {
                s.resolve
                    .insert("Git.corp.example".into(), "10.0.0.1".into());
            },
            &|s| {
                s.resolve
                    .insert("git.corp.example".into(), "other.example".into());
            },
            &|s| {
                s.resolve
                    .insert("git.corp.example".into(), "10.0.0.1:0".into());
            },
            &|s| {
                s.internal_domains.insert("*.example".into());
            },
            &|s| {
                s.internal_domains.insert("git.corp.example:8443".into());
            },
            &|s| {
                s.ca_files.insert("relative/ca.pem".into());
            },
            &|s| s.upstream_proxy = Some("http://proxy.corp.example:3128".into()),
            &|s| {
                let files = s.client_certs["api.corp.example"].clone();
                s.client_certs.insert("api.corp.example:8443".into(), files);
            },
            &|s| {
                s.client_certs.insert(
                    "other.corp.example".into(),
                    ClientCert {
                        cert: "laptop.pem".into(),
                        key: "/etc/corp/laptop.key".into(),
                    },
                );
            },
        ];
        for change in broken {
            let mut settings = ok.clone();
            change(&mut settings);
            assert!(settings.validate().is_err(), "{settings:?}");
        }
    }

    #[test]
    fn routing_keeps_pinned_and_internal_names_off_the_proxy() {
        let network = Network::new(&Settings {
            resolve: [("pinned.corp.example".to_owned(), "127.0.0.1:1".to_owned())].into(),
            internal_domains: ["*.corp.example".to_owned()].into(),
            upstream_proxy: Some("127.0.0.1:3128".into()),
            tunnels: [(
                "tunnelled.example".to_owned(),
                ["/bin/sleep", "{port}"].map(String::from).into(),
            )]
            .into(),
            ..Default::default()
        })
        .unwrap();
        assert!(network.via_proxy("registry.npmjs.org"));
        assert!(!network.via_proxy("pinned.corp.example"));
        assert!(!network.via_proxy("tunnelled.example"));
        assert!(!network.via_proxy("git.corp.example"));
        // The login is asked for at each use, so a renewed one is used at once.
        assert_eq!(network.proxy_authorization(), None);
        let login = Arc::new(Mutex::new("alice:s3cret".to_owned()));
        let asked = login.clone();
        let network =
            network.with_proxy_login(Arc::new(move || asked.lock().ok().map(|l| l.clone())));
        assert_eq!(
            network.proxy_authorization().as_deref(),
            Some("Basic YWxpY2U6czNjcmV0")
        );
        *login.lock().unwrap() = "alice:renewed".into();
        assert_eq!(
            network.proxy_authorization().as_deref(),
            Some("Basic YWxpY2U6cmVuZXdlZA==")
        );
        assert!(!Network::public().unwrap().via_proxy("registry.npmjs.org"));
    }

    // A forward proxy that records the request head and then echoes.
    async fn forward_proxy(listener: TcpListener, status: &'static str) -> String {
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(peer.read_u8().await.unwrap());
        }
        peer.write_all(format!("HTTP/1.1 {status}\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut bytes = [0u8; 4];
        if peer.read_exact(&mut bytes).await.is_ok() {
            peer.write_all(&bytes).await.unwrap();
        }
        String::from_utf8(head).unwrap()
    }

    #[tokio::test]
    async fn a_pinned_name_is_dialed_at_its_address_and_others_through_the_proxy() {
        let direct = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = Network::new(&Settings {
            resolve: [(
                "pinned.corp.example".to_owned(),
                direct.local_addr().unwrap().to_string(),
            )]
            .into(),
            upstream_proxy: Some(proxy.local_addr().unwrap().to_string()),
            ..Default::default()
        })
        .unwrap()
        .with_proxy_login(Arc::new(|| Some("alice:s3cret".into())));

        // The pin replaces both resolution and the port.
        let accepted = tokio::spawn(async move { direct.accept().await.is_ok() });
        network.dial("pinned.corp.example", 443).await.unwrap();
        assert!(accepted.await.unwrap());

        let seen = tokio::spawn(forward_proxy(proxy, "200 Connection established"));
        let mut tunnel = network.dial("api.example.org", 443).await.unwrap();
        tunnel.write_all(b"ping").await.unwrap();
        let mut reply = [0u8; 4];
        tunnel.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ping");
        assert_eq!(
            seen.await.unwrap(),
            "CONNECT api.example.org:443 HTTP/1.1\r\nHost: api.example.org:443\r\n\
             Proxy-Authorization: Basic YWxpY2U6czNjcmV0\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn a_refusing_proxy_and_a_local_answer_both_fail_the_dial() {
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let network = Network::new(&Settings {
            upstream_proxy: Some(proxy.local_addr().unwrap().to_string()),
            ..Default::default()
        })
        .unwrap();
        let seen = tokio::spawn(forward_proxy(proxy, "407 Proxy Authentication Required"));
        let error = network.dial("api.example.org", 443).await.unwrap_err();
        assert!(
            format!("{error:#}").contains("requires authentication"),
            "{error:#}"
        );
        assert!(!seen.await.unwrap().contains("Proxy-Authorization"));
        // Without a pin or an internal rule, a name that resolves to this
        // machine is refused.
        let error = Network::public()
            .unwrap()
            .dial("localhost", 80)
            .await
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("no public address"),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn a_named_destination_is_an_address_the_profile_wrote_or_a_name_under_the_usual_rules() {
        let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = local.local_addr().unwrap().port();
        let network = Arc::new(Network::public().unwrap());
        // An address or `localhost` in a profile is the grant itself.
        for host in ["127.0.0.1", "localhost"] {
            let network = network.clone();
            let accepted =
                tokio::spawn(async move { network.dial_named(host, port).await.is_ok() });
            assert!(
                local.accept().await.is_ok() && accepted.await.unwrap(),
                "{host}"
            );
        }
        // A name is not: one that leads to this machine needs a pin, as
        // anywhere else. `localtest.me` and its like resolve to loopback.
        let pinned = Network::new(&Settings {
            resolve: [("db.corp.example".to_owned(), format!("127.0.0.1:{port}"))].into(),
            ..Default::default()
        })
        .unwrap();
        let accepted =
            tokio::spawn(async move { pinned.dial_named("db.corp.example", 5432).await.is_ok() });
        assert!(local.accept().await.is_ok() && accepted.await.unwrap());
        let error = network
            .dial_named("localhost.", port)
            .await
            .err()
            .map(|error| format!("{error:#}"))
            .unwrap_or_default();
        assert!(
            error.contains("no public address") || error.contains("lookup"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn a_tunnel_is_opened_on_first_use_and_closed_with_the_network() {
        let dir = std::env::temp_dir().join(format!("wicket-net-tunnel-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (script, pid) = (dir.join("forward.py"), dir.join("pid"));
        // What `kubectl port-forward` does, in a few lines: listen on the
        // port it is given and answer whoever connects.
        std::fs::write(
            &script,
            "import os, socket, sys\n\
             open(sys.argv[2], 'w').write(str(os.getpid()))\n\
             s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n\
             s.bind(('127.0.0.1', int(sys.argv[1]))); s.listen()\n\
             while True:\n\
             \x20   c, _ = s.accept(); c.sendall(b'through the tunnel'); c.close()\n",
        )
        .unwrap();
        let command = |script: &std::path::Path| -> Vec<String> {
            [
                "/usr/bin/python3",
                "-I",
                script.to_str().unwrap(),
                "{port}",
                pid.to_str().unwrap(),
            ]
            .map(String::from)
            .into()
        };
        let network = Network::new(&Settings {
            tunnels: [
                ("db.corp.example".to_owned(), command(&script)),
                (
                    "broken.corp.example".to_owned(),
                    command(&dir.join("missing.py")),
                ),
            ]
            .into(),
            ..Default::default()
        })
        .unwrap();
        // Nothing runs until the name is dialed.
        assert!(!pid.exists());
        for _ in 0..2 {
            let mut stream = network.dial("db.corp.example", 5432).await.unwrap();
            let mut said = String::new();
            stream.read_to_string(&mut said).await.unwrap();
            assert_eq!(said, "through the tunnel");
        }
        let running = || -> i32 { std::fs::read_to_string(&pid).unwrap().parse().unwrap() };
        let alive = |process: i32| {
            nix::sys::signal::kill(nix::unistd::Pid::from_raw(process), None).is_ok()
        };
        let first = running();
        assert!(alive(first));
        // The program gives up, as such programs do. The next dial starts it
        // again on a port of its own.
        let kill = nix::sys::signal::Signal::SIGKILL;
        nix::sys::signal::kill(nix::unistd::Pid::from_raw(first), kill).unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        let mut stream = network.dial("db.corp.example", 5432).await.unwrap();
        let mut said = String::new();
        stream.read_to_string(&mut said).await.unwrap();
        assert_eq!(said, "through the tunnel");
        let second = running();
        assert!(second != first && alive(second));
        // A program that cannot open its port is an error, with the reason.
        let error = network.dial("broken.corp.example", 5432).await.unwrap_err();
        assert!(format!("{error:#}").contains("ended at once"), "{error:#}");
        drop(network);
        assert!(!alive(second));
        let _ = std::fs::remove_dir_all(dir);
    }
}
