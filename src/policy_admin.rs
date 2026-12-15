//! `wicket policy`: the account's permission profiles, and profiles brought
//! in from elsewhere. A profile is read from a file or fetched from an
//! https:// URL, checked the way a run checks it (its signature, where the
//! account names a signer, and every key it holds), and only then written
//! into the account's policy directory. A run never reads a profile that did
//! not pass, and an organisation can publish its profiles in one place.
use crate::{config, permissions};
use anyhow::{Context, Result, bail, ensure};
use std::{
    ffi::OsString,
    fs,
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

pub const HELP: &str = "\
Manage the account's permission profiles

Usage: wicket policy list
       wicket policy show NAME
       wicket policy check NAME|FILE
       wicket policy add SOURCE [--name NAME] [--replace]
       wicket policy update [NAME]...
       wicket policy remove NAME

SOURCE is a profile file NAME.toml, or an https:// URL of one. Where the
account's settings name a [policy_trust] signer, SOURCE.sig holds that
signer's signature, and add and update refuse a profile without a valid one.
A URL is fetched the way the account's [network] settings reach hosts.
The source is kept beside the profile, so update fetches it again.
";

/// Where a profile comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Source {
    Url(String),
    File(PathBuf),
}

impl Source {
    fn parse(text: &str) -> Result<Self> {
        if text.starts_with("https://") {
            return Ok(Self::Url(text.to_owned()));
        }
        ensure!(
            !text.contains("://"),
            "a profile is fetched from an https:// URL or read from a file, not from {text}"
        );
        Ok(Self::File(std::path::absolute(text)?))
    }

    // The last part of the source's path: the profile's file name.
    fn file_name(&self) -> Option<String> {
        match self {
            Self::Url(url) => {
                let path = url.split(['?', '#']).next()?;
                path.rsplit('/').next().map(str::to_owned)
            }
            Self::File(path) => path.file_name()?.to_str().map(str::to_owned),
        }
    }

    /// The name a profile from here goes by: its file's, without `.toml`.
    fn name(&self) -> Option<String> {
        let file = self.file_name()?;
        let name = file.strip_suffix(".toml")?;
        permissions::identifier(name).then(|| name.to_owned())
    }

    /// Where the signature of the profile is: the same place with `.sig`
    /// after the file name.
    fn signature(&self) -> Self {
        match self {
            Self::Url(url) => {
                let end = url.find(['?', '#']).unwrap_or(url.len());
                Self::Url(format!("{}.sig{}", &url[..end], &url[end..]))
            }
            Self::File(path) => {
                let mut name = path.file_name().unwrap_or_default().to_owned();
                name.push(".sig");
                Self::File(path.with_file_name(name))
            }
        }
    }

    /// What is there, or `None` where nothing is.
    fn fetch(&self, network: &Fetcher, limit: usize) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Url(url) => network.get(url, limit),
            Self::File(path) => {
                let file = match fs::File::open(path) {
                    Ok(file) => file,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                    Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
                };
                let mut data = Vec::new();
                file.take(limit as u64 + 1).read_to_end(&mut data)?;
                ensure!(
                    data.len() <= limit,
                    "{} is larger than {} KiB",
                    path.display(),
                    limit / 1024
                );
                Ok(Some(data))
            }
        }
    }
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Url(url) => f.write_str(url),
            Self::File(path) => write!(f, "{}", path.display()),
        }
    }
}

/// Fetches over https the way the account reaches hosts: its pinned
/// addresses, forward proxy, tunnels and certificate authorities. Built only
/// when a URL is fetched, so a file source needs no network settings.
struct Fetcher<'a> {
    personal: &'a config::Personal,
    network: std::cell::OnceCell<std::sync::Arc<wicket_net::Network>>,
}

impl Fetcher<'_> {
    fn get(&self, url: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        let network = match self.network.get() {
            Some(network) => network.clone(),
            None => {
                let base =
                    crate::brokers::Base::with(self.personal.network(), self.personal.secrets())
                        .context("[network] in the account settings")?;
                self.network.get_or_init(|| base.network).clone()
            }
        };
        https(&network, url, limit)
    }
}

// One GET over https. A redirect is refused rather than followed: the
// address that is kept is the one that was checked.
fn https(network: &wicket_net::Network, url: &str, limit: usize) -> Result<Option<Vec<u8>>> {
    use http_body_util::{BodyExt, Empty, Limited};
    use hyper::{Request, StatusCode, body::Bytes, header};
    use hyper_util::rt::TokioIo;
    let uri: hyper::Uri = url.parse().with_context(|| format!("not a URL: {url}"))?;
    ensure!(
        uri.scheme_str() == Some("https"),
        "profiles are fetched over https only: {url}"
    );
    let authority = uri
        .authority()
        .with_context(|| format!("no host in {url}"))?;
    ensure!(
        !authority.as_str().contains('@'),
        "a profile URL carries no user name or password: {url}"
    );
    let host = wicket_net::canonical_host(authority.host())
        .with_context(|| format!("not a host name in {url}"))?;
    let port = authority.port_u16().unwrap_or(443);
    let target = uri.path_and_query().map_or("/", |p| p.as_str()).to_owned();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let exchange = async {
            let stream = network.dial(&host, port).await?;
            let name = tokio_rustls::rustls::pki_types::ServerName::try_from(host.clone())?;
            let tls = network
                .tls_for(&host)
                .connect(name, stream)
                .await
                .with_context(|| format!("TLS to {host}"))?;
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(tls)).await?;
            tokio::spawn(connection);
            let named = match port {
                443 => host.clone(),
                _ => format!("{host}:{port}"),
            };
            let request = Request::get(target.as_str())
                .header(header::HOST, named)
                .header(
                    header::USER_AGENT,
                    concat!("wicket/", env!("CARGO_PKG_VERSION")),
                )
                .header(header::ACCEPT_ENCODING, "identity")
                .body(Empty::<Bytes>::new())?;
            Ok::<_, anyhow::Error>(sender.send_request(request).await?)
        };
        let response = tokio::time::timeout(Duration::from_secs(30), exchange)
            .await
            .with_context(|| format!("{url} did not answer within 30 seconds"))??;
        match response.status() {
            StatusCode::NOT_FOUND => return Ok(None),
            status if status.is_success() => {}
            status if status.is_redirection() => {
                bail!("{url} answered {status}; give the address it moved to")
            }
            status => bail!("{url} answered {status}"),
        }
        let read = Limited::new(response.into_body(), limit).collect();
        let body = tokio::time::timeout(Duration::from_secs(30), read)
            .await
            .with_context(|| format!("{url} did not finish within 30 seconds"))?
            .map_err(|_| {
                anyhow::anyhow!("{url} is larger than {} KiB or broke off", limit / 1024)
            })?;
        Ok(Some(body.to_bytes().to_vec()))
    })
}

/// The account's policy directory, created when a profile is first added.
fn directory(home: &Path) -> Result<PathBuf> {
    config::trusted(&config::personal_dir(home).join("policies"))
}

// Where the source of an added profile is kept.
fn source_file(profile: &Path) -> PathBuf {
    profile.with_extension("toml.source")
}

fn digest(data: &[u8]) -> String {
    crate::hex::encode(ring::digest::digest(&ring::digest::SHA256, data))
}

// Replace `path` with `data` in one step: a reader sees the old file or the
// new one, never part of either.
fn publish(path: &Path, data: &[u8]) -> Result<()> {
    let dir = path.parent().context("a file in a directory")?;
    let temporary = dir.join(format!(
        ".{}.{}.new",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    ));
    let written = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        file.write_all(data)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written.with_context(|| format!("write {}", path.display()))
}

/// Write a profile into the account's policy directory, in one step.
pub fn write_profile(file: &Path, data: &[u8]) -> Result<()> {
    fs::create_dir_all(file.parent().context("policy directory")?)?;
    publish(file, data)
}

fn remove_if_present(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e).with_context(|| format!("remove {}", path.display())),
    }
}

/// What a profile from `source` is, once it passed every check.
struct Fetched {
    data: Vec<u8>,
    signature: Option<Vec<u8>>,
    signer: Option<String>,
    profile: permissions::Profile,
}

fn fetch(
    home: &Path,
    personal: &config::Personal,
    fetcher: &Fetcher,
    name: &str,
    source: &Source,
) -> Result<Fetched> {
    let data = source
        .fetch(fetcher, permissions::PROFILE_LIMIT)?
        .with_context(|| format!("no profile at {source}"))?;
    let signature = source.signature().fetch(fetcher, 64 * 1024)?;
    let signer = match personal.policy_trust() {
        Some(trust) => {
            let signature = signature.as_deref().with_context(|| {
                format!(
                    "this account takes profiles signed by {} only, and {} is missing",
                    trust.principal,
                    source.signature()
                )
            })?;
            permissions::verify(home, name, &data, signature, trust, &mut Vec::new())
                .with_context(|| format!("the signature of {source}"))?;
            Some(trust.principal.clone())
        }
        None => None,
    };
    let profile = permissions::parse(&data).with_context(|| format!("the profile at {source}"))?;
    Ok(Fetched {
        data,
        signature,
        signer,
        profile,
    })
}

// What a profile lets a run reach, in a line.
fn summary(profile: &permissions::Profile) -> String {
    let grants = &profile.grants;
    let mut parts = Vec::new();
    let mut count = |n: usize, what: &str| {
        if n > 0 {
            parts.push(format!("{n} {what}"));
        }
    };
    count(grants.allow_domains.len(), "hosts");
    count(grants.read_only_domains.len(), "read-only hosts");
    count(grants.credentials.len(), "credentials");
    count(
        grants.services.len() + grants.use_services.len(),
        "services",
    );
    count(grants.connect_local.len(), "local ports");
    if parts.is_empty() {
        "no network".into()
    } else {
        parts.join(", ")
    }
}

// Write a profile that passed, its signature and its source together. The
// profile goes last: until it is in place the old one, with its old
// signature, stays whole, and a run that reads in between fails closed.
fn install(file: &Path, fetched: &Fetched, source: &Source) -> Result<()> {
    let dir = file.parent().context("policy directory")?;
    fs::create_dir_all(dir)?;
    let signature = permissions::signature_file(file);
    match &fetched.signature {
        Some(bytes) => publish(&signature, bytes)?,
        None => remove_if_present(&signature)?,
    }
    publish(&source_file(file), format!("{source}\n").as_bytes())?;
    publish(file, &fetched.data)
}

fn add(home: &Path, args: &[OsString]) -> Result<u8> {
    use lexopt::{
        Arg::{Long, Value},
        ValueExt,
    };
    let (mut source, mut name, mut replace) = (None, None, false);
    let mut parser = lexopt::Parser::from_args(args.iter().cloned());
    while let Some(arg) = parser.next()? {
        match arg {
            Long("name") => name = Some(parser.value()?.string()?),
            Long("replace") => replace = true,
            Value(value) if source.is_none() => source = Some(value.string()?),
            other => return Err(other.unexpected().into()),
        }
    }
    let source = Source::parse(
        &source.context("usage: wicket policy add SOURCE [--name NAME] [--replace]")?,
    )?;
    let name = match name {
        Some(name) => name,
        None => source.name().with_context(|| {
            format!("{source} is not named NAME.toml; give the profile a name with --name")
        })?,
    };
    let file = permissions::account_file(home, &name)?;
    let personal = config::Personal::load(home)?;
    let fetcher = Fetcher {
        personal: &personal,
        network: Default::default(),
    };
    let fetched = fetch(home, &personal, &fetcher, &name, &source)?;
    let new = digest(&fetched.data);
    match fs::read(&file) {
        Ok(old) if old == fetched.data => {
            println!("{name}: unchanged, sha256 {new}");
            // The source may still be a new one.
            return install(&file, &fetched, &source).map(|()| 0);
        }
        Ok(old) => ensure!(
            replace,
            "the account has a profile named {name} (sha256 {}); add --replace to put the one from {source} in its place",
            digest(&old)
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e).with_context(|| format!("read {}", file.display())),
    }
    install(&file, &fetched, &source)?;
    println!(
        "{name}: added from {source}, sha256 {new}, {}",
        match &fetched.signer {
            Some(signer) => format!("signed by {signer}"),
            None => "not signed".into(),
        }
    );
    println!("  grants: {}", summary(&fetched.profile));
    println!("  use it: wicket --policy {name} -- PROGRAM ...");
    Ok(0)
}

fn update(home: &Path, args: &[OsString]) -> Result<u8> {
    let dir = directory(home)?;
    let names: Vec<String> = if args.is_empty() {
        listed(&dir)?
            .into_iter()
            .filter(|name| source_file(&dir.join(format!("{name}.toml"))).exists())
            .collect()
    } else {
        args.iter()
            .map(|a| {
                a.to_str()
                    .map(str::to_owned)
                    .context("a profile name is text")
            })
            .collect::<Result<_>>()?
    };
    if names.is_empty() {
        println!("No profile was added from a source; see wicket policy add.");
        return Ok(0);
    }
    let personal = config::Personal::load(home)?;
    let fetcher = Fetcher {
        personal: &personal,
        network: Default::default(),
    };
    let mut failed = false;
    for name in names {
        let result = (|| -> Result<String> {
            let file = permissions::account_file(home, &name)?;
            let recorded = fs::read_to_string(source_file(&file))
                .with_context(|| format!("{name} was not added from a source"))?;
            let source = Source::parse(recorded.trim())?;
            let fetched = fetch(home, &personal, &fetcher, &name, &source)?;
            let old = fs::read(&file).ok();
            let new = digest(&fetched.data);
            if old.as_deref() == Some(&fetched.data[..]) {
                install(&file, &fetched, &source)?;
                return Ok(format!("unchanged, sha256 {new}"));
            }
            install(&file, &fetched, &source)?;
            Ok(match old {
                Some(old) => format!("updated from {source}, sha256 {} -> {new}", digest(&old)),
                None => format!("restored from {source}, sha256 {new}"),
            })
        })();
        match result {
            Ok(said) => println!("{name}: {said}"),
            Err(error) => {
                failed = true;
                println!("{name}: not updated: {error:#}");
            }
        }
    }
    Ok(u8::from(failed))
}

// The names of the profiles in the directory, in order.
fn listed(dir: &Path) -> Result<Vec<String>> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", dir.display())),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry?;
        if let Some(name) = entry
            .file_name()
            .to_str()
            .and_then(|n| n.strip_suffix(".toml"))
            .filter(|n| permissions::identifier(n))
        {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

/// The names of the account's profiles, in order.
pub fn names(home: &Path) -> Result<Vec<String>> {
    listed(&directory(home)?)
}

/// How a profile in the account's directory stands: its digest, signature
/// and source, or why it does not load.
pub fn status(home: &Path, personal: &config::Personal, name: &str) -> String {
    let file = match permissions::account_file(home, name) {
        Ok(file) => file,
        Err(error) => return format!("{error:#}"),
    };
    let source = fs::read_to_string(source_file(&file))
        .ok()
        .map(|s| format!(", from {}", s.trim()))
        .unwrap_or_default();
    match permissions::load(home, name, personal.policy_trust()) {
        Ok(loaded) => {
            let signer = match (&loaded.signer, permissions::signature_file(&file).exists()) {
                (Some(signer), _) => format!("signed by {signer}"),
                (None, true) => "signature not checked: the account names no [policy_trust]".into(),
                (None, false) => "not signed".into(),
            };
            format!(
                "sha256 {}, {signer}, {}{source}",
                &loaded.digest[..12],
                summary(&loaded.profile)
            )
        }
        Err(error) => format!("does not load: {error:#}{source}"),
    }
}

fn list(home: &Path) -> Result<u8> {
    let dir = directory(home)?;
    let names = listed(&dir)?;
    if names.is_empty() {
        println!("No profiles in {}", dir.display());
        return Ok(0);
    }
    let personal = config::Personal::load(home)?;
    let width = names.iter().map(String::len).max().unwrap_or(0);
    for name in names {
        println!("{name:width$}  {}", status(home, &personal, &name));
    }
    Ok(0)
}

fn show(home: &Path, name: &str) -> Result<u8> {
    let personal = config::Personal::load(home)?;
    let file = permissions::account_file(home, name)?;
    let data = permissions::bytes(&file, &mut Vec::new())?;
    println!("# {}", file.display());
    println!("# {}", status(home, &personal, name));
    std::io::stdout().write_all(&data)?;
    if !data.ends_with(b"\n") {
        println!();
    }
    Ok(0)
}

fn check(home: &Path, target: &str) -> Result<u8> {
    let personal = config::Personal::load(home)?;
    let trust = personal.policy_trust();
    let loaded = if target.contains('/') || target.ends_with(".toml") {
        permissions::load_file(home, Path::new(target), trust)?
    } else {
        permissions::load(home, target, trust)?
    };
    println!(
        "{}: loads, sha256 {}, {}, {}",
        loaded.name,
        loaded.digest,
        match &loaded.signer {
            Some(signer) => format!("signed by {signer}"),
            None => "signature not required".into(),
        },
        summary(&loaded.profile)
    );
    Ok(0)
}

fn remove(home: &Path, name: &str) -> Result<u8> {
    let file = permissions::account_file(home, name)?;
    ensure!(file.exists(), "the account has no profile named {name}");
    remove_if_present(&file)?;
    remove_if_present(&permissions::signature_file(&file))?;
    remove_if_present(&source_file(&file))?;
    println!("{name}: removed");
    Ok(0)
}

/// `wicket policy ...`, with the arguments after `policy`.
pub fn run(home: &Path, args: &[OsString]) -> Result<u8> {
    let words: Vec<&str> = args.iter().map(|a| a.to_str().unwrap_or("")).collect();
    match words.as_slice() {
        [] | ["-h" | "--help" | "help", ..] => {
            print!("{HELP}");
            Ok(0)
        }
        ["list"] => list(home),
        ["show", name] => show(home, name),
        ["check", target] => check(home, target),
        ["add", ..] => add(home, &args[1..]),
        ["update", ..] => update(home, &args[1..]),
        ["remove", name] => remove(home, name),
        _ => bail!("usage: see wicket policy --help"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn a_source_is_a_url_or_a_file_and_its_signature_sits_beside_it() {
        let url = Source::parse("https://policies.example.com/team/npm.toml?ref=main").unwrap();
        assert_eq!(url.name().as_deref(), Some("npm"));
        assert_eq!(
            url.signature(),
            Source::Url("https://policies.example.com/team/npm.toml.sig?ref=main".into())
        );
        let file = Source::parse("/srv/policies/corp_npm.toml").unwrap();
        assert_eq!(file.name().as_deref(), Some("corp_npm"));
        assert_eq!(
            file.signature(),
            Source::File("/srv/policies/corp_npm.toml.sig".into())
        );
        // A name the account cannot keep needs --name.
        assert_eq!(
            Source::parse("/srv/x/my-profile.toml").unwrap().name(),
            None
        );
        assert_eq!(
            Source::parse("https://a.example.com/p").unwrap().name(),
            None
        );
        for refused in ["http://policies.example.com/a.toml", "ftp://x/a.toml"] {
            assert!(Source::parse(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn a_fetch_is_https_to_a_named_host_without_a_login() {
        let network = wicket_net::Network::public().unwrap();
        for refused in [
            "http://example.com/a.toml",
            "https://user:pw@example.com/a.toml",
            "https://10.0.0.1/a.toml",
        ] {
            assert!(https(&network, refused, 1024).is_err(), "{refused}");
        }
    }

    fn account() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().canonicalize().unwrap();
        fs::create_dir_all(config::personal_dir(&home)).unwrap();
        let published = home.join("published");
        fs::create_dir(&published).unwrap();
        (dir, home, published)
    }

    fn args(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    #[test]
    fn a_profile_is_added_updated_and_removed_from_a_file_source() {
        let (_dir, home, published) = account();
        let source = published.join("api.toml");
        fs::write(&source, "allow_domains = [\"api.example.com\"]\n").unwrap();
        let path = source.to_str().unwrap();
        assert_eq!(run(&home, &args(&["add", path])).unwrap(), 0);
        let kept = permissions::account_file(&home, "api").unwrap();
        assert_eq!(fs::read(&kept).unwrap(), fs::read(&source).unwrap());
        assert_eq!(fs::read_to_string(source_file(&kept)).unwrap().trim(), path);
        let loaded = permissions::load(&home, "api", None).unwrap();
        assert!(
            loaded
                .profile
                .grants
                .allow_domains
                .contains("api.example.com")
        );
        // A profile that does not load is never written.
        fs::write(
            &source,
            "allow_domains = [\"api.example.com\"]\nnetwork = 'full'\n",
        )
        .unwrap();
        assert!(run(&home, &args(&["update"])).unwrap() != 0);
        assert!(fs::read_to_string(&kept).unwrap().ends_with("]\n"));
        // A new version replaces the old one.
        fs::write(
            &source,
            "allow_domains = [\"api.example.com\", \"cdn.example.com\"]\n",
        )
        .unwrap();
        assert_eq!(run(&home, &args(&["update", "api"])).unwrap(), 0);
        assert!(
            fs::read_to_string(&kept)
                .unwrap()
                .contains("cdn.example.com")
        );
        // Adding over a different profile of the same name takes --replace.
        let other = published.join("other.toml");
        fs::write(&other, "allow_domains = [\"other.example.com\"]\n").unwrap();
        let other = other.to_str().unwrap();
        assert!(run(&home, &args(&["add", other, "--name", "api"])).is_err());
        run(&home, &args(&["add", other, "--name", "api", "--replace"])).unwrap();
        assert!(
            fs::read_to_string(&kept)
                .unwrap()
                .contains("other.example.com")
        );
        assert_eq!(run(&home, &args(&["check", "api"])).unwrap(), 0);
        assert_eq!(run(&home, &args(&["remove", "api"])).unwrap(), 0);
        assert!(!kept.exists() && !source_file(&kept).exists());
        assert!(run(&home, &args(&["remove", "api"])).is_err());
    }

    fn ssh_keygen(args: &[&str]) {
        let status = Command::new("/usr/bin/ssh-keygen")
            .args(args)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "ssh-keygen {args:?}");
    }

    #[test]
    fn an_account_that_names_a_signer_takes_only_profiles_it_signed() {
        let (_dir, home, published) = account();
        let key = home.join("signer");
        ssh_keygen(&["-q", "-t", "ed25519", "-N", "", "-f", key.to_str().unwrap()]);
        let public = fs::read_to_string(key.with_extension("pub")).unwrap();
        let settings = config::personal_dir(&home);
        fs::write(
            settings.join("allowed_signers"),
            format!("platform {public}"),
        )
        .unwrap();
        fs::write(
            settings.join("config.toml"),
            "[policy_trust]\nprincipal = 'platform'\n",
        )
        .unwrap();
        let source = published.join("npm.toml");
        fs::write(&source, "allow_domains = [\"registry.npmjs.org\"]\n").unwrap();
        let path = source.to_str().unwrap();
        // Without a signature it is refused, and nothing is written.
        let error = run(&home, &args(&["add", path])).unwrap_err();
        assert!(
            format!("{error:#}").contains("npm.toml.sig is missing"),
            "{error:#}"
        );
        let kept = permissions::account_file(&home, "npm").unwrap();
        assert!(!kept.exists());
        // Signed for another profile's name, it is refused too.
        // ssh-keygen keeps a signature that is already there unless told
        // otherwise, so the old one goes first.
        let sign = |namespace: &str| {
            let _ = fs::remove_file(format!("{path}.sig"));
            ssh_keygen(&[
                "-Y",
                "sign",
                "-q",
                "-f",
                key.to_str().unwrap(),
                "-n",
                namespace,
                path,
            ]);
        };
        sign("wicket-policy-v1.other");
        assert!(run(&home, &args(&["add", path])).is_err());
        assert!(!kept.exists());
        sign("wicket-policy-v1.npm");
        assert_eq!(run(&home, &args(&["add", path])).unwrap(), 0);
        let loaded = permissions::load(
            &home,
            "npm",
            Some(&permissions::Trust {
                principal: "platform".into(),
            }),
        )
        .unwrap();
        assert_eq!(loaded.signer.as_deref(), Some("platform"));
        // A change that was not signed again does not replace it.
        fs::write(
            &source,
            "allow_domains = [\"registry.npmjs.org\", \"evil.example\"]\n",
        )
        .unwrap();
        assert_ne!(run(&home, &args(&["update", "npm"])).unwrap(), 0);
        assert!(!fs::read_to_string(&kept).unwrap().contains("evil.example"));
    }

    // An HTTPS server for `host` under a throwaway authority, answering each
    // path in `served` and 404 for the rest. Returns its port and the
    // authority's file.
    fn https_server(
        dir: &Path,
        host: &str,
        served: std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<String, String>>>,
    ) -> (u16, PathBuf) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::rustls::{
            ServerConfig,
            pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
        };
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let authority_key = rcgen::KeyPair::generate().unwrap();
        let authority = params.self_signed(&authority_key).unwrap();
        let mut params = rcgen::CertificateParams::new(vec![host.to_owned()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let key = rcgen::KeyPair::generate().unwrap();
        let leaf = params.signed_by(&key, &authority, &authority_key).unwrap();
        let file = dir.join("authority.pem");
        fs::write(&file, authority.pem()).unwrap();
        let config = std::sync::Arc::new(
            ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(
                    vec![leaf.der().clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
                )
                .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        return;
                    };
                    let acceptor = tokio_rustls::TlsAcceptor::from(config.clone());
                    let served = served.clone();
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        let mut head = Vec::new();
                        let mut byte = [0u8; 1];
                        while !head.ends_with(b"\r\n\r\n") {
                            if tls.read(&mut byte).await.unwrap_or(0) == 0 {
                                return;
                            }
                            head.push(byte[0]);
                        }
                        let head = String::from_utf8_lossy(&head).into_owned();
                        let path = head.split(' ').nth(1).unwrap_or("").to_owned();
                        let body = served.lock().unwrap().get(&path).cloned();
                        let reply = match body {
                            Some(body) => format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            ),
                            None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                        };
                        let _ = tls.write_all(reply.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    });
                }
            });
        });
        (port, file)
    }

    #[test]
    fn a_profile_is_fetched_the_way_the_accounts_network_reaches_hosts() {
        let (_dir, home, published) = account();
        let served = std::sync::Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
        served.lock().unwrap().insert(
            "/team/api.toml".to_owned(),
            "allow_domains = [\"api.example.com\"]\n".to_owned(),
        );
        let host = "policies.example.test";
        let (port, authority) = https_server(&published, host, served.clone());
        // The name is pinned to this machine and the authority is the
        // account's: without either the fetch would fail.
        fs::write(
            config::personal_dir(&home).join("config.toml"),
            format!(
                "[network]\nca_files = [{:?}]\n[network.resolve]\n{host:?} = \"127.0.0.1:{port}\"\n",
                authority.display().to_string()
            ),
        )
        .unwrap();
        let url = format!("https://{host}/team/api.toml");
        assert_eq!(run(&home, &args(&["add", &url])).unwrap(), 0);
        let kept = permissions::account_file(&home, "api").unwrap();
        assert!(
            fs::read_to_string(&kept)
                .unwrap()
                .contains("api.example.com")
        );
        assert_eq!(fs::read_to_string(source_file(&kept)).unwrap().trim(), url);
        // A new version at the source is taken by update.
        served.lock().unwrap().insert(
            "/team/api.toml".to_owned(),
            "allow_domains = [\"api.example.com\", \"cdn.example.com\"]\n".to_owned(),
        );
        assert_eq!(run(&home, &args(&["update"])).unwrap(), 0);
        assert!(
            fs::read_to_string(&kept)
                .unwrap()
                .contains("cdn.example.com")
        );
        // Gone from the source, the profile stays as it was.
        served.lock().unwrap().clear();
        assert_ne!(run(&home, &args(&["update", "api"])).unwrap(), 0);
        assert!(
            fs::read_to_string(&kept)
                .unwrap()
                .contains("cdn.example.com")
        );
        let missing = format!("https://{host}/team/other.toml");
        assert!(run(&home, &args(&["add", &missing])).is_err());
    }

    #[test]
    fn a_profile_file_elsewhere_loads_under_its_own_name() {
        let (_dir, home, published) = account();
        let file = published.join("ci.toml");
        fs::write(&file, "allow_domains = [\"ci.example.com\"]\n").unwrap();
        let loaded = permissions::load_file(&home, &file, None).unwrap();
        assert_eq!(loaded.name, "ci");
        assert_eq!(loaded.source, Some(format!("file {}", file.display())));
        assert!(permissions::load_file(&home, &published.join("ci.txt"), None).is_err());
        let text = permissions::load_text("external", b"allow_domains = []", "a descriptor", None)
            .unwrap();
        assert_eq!(text.source.as_deref(), Some("a descriptor"));
        let trust = permissions::Trust {
            principal: "platform".into(),
        };
        let error = permissions::load_text("external", b"", "a descriptor", Some(&trust))
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("signed profiles only"),
            "{error}"
        );
    }
}
