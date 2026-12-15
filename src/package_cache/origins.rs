//! Preflight all package names before handing any of them to a public broker.
//! A private/unknown route in one layer cannot be relaxed by another layer.
use crate::config::{self, Effective};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};
use yaml_serde::Value;

pub(super) fn read_file(path: &Path, plan: &Effective, max: usize) -> Result<Option<Vec<u8>>> {
    let path = config::literal(path)?;
    if !path.try_exists()? {
        return Ok(None);
    }
    ensure!(
        !plan
            .limits
            .deny_read
            .iter()
            .any(|deny| path.starts_with(deny))
            && !path.components().any(|part| {
                let name = part.as_os_str().as_encoded_bytes();
                name.eq_ignore_ascii_case(b".env")
                    || name
                        .get(..5)
                        .is_some_and(|p| p.eq_ignore_ascii_case(b".env."))
            }),
        "configuration or lockfile hidden by project policy: {}",
        path.display()
    );
    // Use directory descriptors throughout. A concurrent rename cannot
    // turn an already-inspected parent into a symlink to another directory.
    use rustix::fs::{Mode, OFlags, open, openat};
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW;
    let mut dir = open("/", flags | OFlags::DIRECTORY, Mode::empty())?;
    for part in path
        .parent()
        .context("file has no parent")?
        .strip_prefix("/")?
        .iter()
    {
        dir = openat(&dir, part, flags | OFlags::DIRECTORY, Mode::empty())?;
    }
    let fd = openat(
        &dir,
        path.file_name().context("file has no name")?,
        flags | OFlags::NONBLOCK,
        Mode::empty(),
    )?;
    let f = fs::File::from(fd);
    let m = f.metadata()?;
    ensure!(
        m.is_file() && m.nlink() == 1,
        "expected regular file without hard links: {}",
        path.display()
    );
    let mut bytes = Vec::new();
    f.take(max as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= max, "file too large: {}", path.display());
    Ok(Some(bytes))
}

pub(super) fn lockfile(plan: &Effective, name: &str) -> Result<Vec<u8>> {
    for dir in plan
        .cwd
        .ancestors()
        .take_while(|p| p.starts_with(&plan.root))
    {
        if let Some(bytes) = read_file(&dir.join(name), plan, 16 * 1024 * 1024)? {
            return Ok(bytes);
        }
    }
    bail!("no {name} in project; run from the workspace root")
}

#[derive(Default)]
struct Routes {
    rules: BTreeMap<String, bool>,
}
impl Routes {
    fn route(&mut self, scope: &str, value: &str) -> Result<()> {
        let scope = scope.trim_start_matches('@').to_ascii_lowercase();
        ensure!(
            scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
            "unresolved registry scope"
        );
        let public = matches!(
            value.trim().trim_end_matches('/'),
            "https://registry.npmjs.org" | "https://registry.yarnpkg.com"
        );
        self.rules
            .entry(scope)
            .and_modify(|allowed| *allowed &= public)
            .or_insert(public);
        Ok(())
    }
    fn check(&self, name: &str, explicit_public_url: bool) -> Result<()> {
        let scope = name
            .split_once('/')
            .map(|(s, _)| s.trim_start_matches('@').to_ascii_lowercase());
        if let Some(scope) = &scope {
            ensure!(
                explicit_public_url || self.rules.contains_key(scope),
                "public cache refused: @{scope} has no explicit registry route; configure the scope before warming"
            );
        }
        let public = scope
            .and_then(|s| self.rules.get(&s))
            .or_else(|| self.rules.get(""))
            .copied()
            .unwrap_or(true);
        ensure!(
            public,
            "public cache refused: package has a private or unresolved registry route"
        );
        Ok(())
    }
    fn ini(&mut self, input: &str) -> Result<()> {
        for raw in input.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with(['#', ';']) {
                continue;
            }
            ensure!(
                !line.ends_with('\\') && !line.starts_with('['),
                "unsupported registry configuration syntax"
            );
            let Some((key, value)) = line.split_once('=') else {
                ensure!(
                    !line.to_ascii_lowercase().contains("registry"),
                    "ambiguous registry declaration"
                );
                continue;
            };
            let key = key.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
            ensure!(
                !key.contains('$')
                    && !matches!(
                        key.as_str(),
                        "userconfig" | "globalconfig" | "include" | "pnpmfile" | "global-pnpmfile"
                    ),
                "indirect registry configuration"
            );
            let value = value.trim().trim_matches(['"', '\'']);
            if key == "registry" {
                self.route("", value)?;
            } else if let Some(scope) = key.strip_suffix(":registry") {
                ensure!(scope.starts_with('@'), "invalid scope");
                self.route(scope, value)?;
            } else if key.contains("registr") && !key.starts_with("//") {
                bail!("unsupported registry declaration")
            }
        }
        Ok(())
    }
    fn yaml(&mut self, input: &str, yarn: bool) -> Result<()> {
        let doc: Value =
            yaml_serde::from_str(input).map_err(|_| anyhow::anyhow!("invalid registry YAML"))?;
        if doc.is_null() {
            return Ok(());
        }
        let map = doc
            .as_mapping()
            .context("registry configuration must be a mapping")?;
        for (key, value) in map {
            let key = key.as_str().context("invalid configuration key")?;
            match (yarn, key) {
                (true, "plugins") if value.as_sequence().is_none_or(|items| !items.is_empty()) => {
                    bail!("custom Yarn plugins make registry routing ambiguous")
                }
                (false, "pnpmfile" | "globalPnpmfile")
                    if value.as_sequence().is_none_or(|items| !items.is_empty()) =>
                {
                    bail!("custom pnpm hook makes registry routing ambiguous")
                }
                (_, "<<")
                | (
                    false,
                    "configDependencies" | "configIncludes" | "include" | "includes"
                    | "namedRegistries" | "extend" | "extends",
                ) => bail!("indirect registry configuration cannot be resolved for public cache"),
                (false, "registry") | (true, "npmRegistryServer") => {
                    self.route("", value.as_str().unwrap_or(""))?
                }
                (true, "npmScopes") => {
                    for (scope, settings) in value.as_mapping().context("invalid npmScopes")? {
                        let scope = scope.as_str().context("invalid scope")?;
                        let settings = settings.as_mapping().context("invalid npmScopes entry")?;
                        ensure!(!settings.contains_key("<<"), "indirect npmScopes entry");
                        if let Some(url) = settings.get("npmRegistryServer") {
                            self.route(scope, url.as_str().unwrap_or(""))?
                        }
                    }
                }
                (false, "registries") => {
                    for (key, entry) in value.as_mapping().context("invalid registries")? {
                        let key = key.as_str().context("invalid registry key")?;
                        if key == "default" || key.starts_with('@') {
                            self.route(
                                if key == "default" { "" } else { key },
                                entry.as_str().unwrap_or(""),
                            )?;
                        } else {
                            let fields = entry
                                .as_mapping()
                                .context("unsupported registry declaration")?;
                            ensure!(
                                !fields.contains_key("prefix")
                                    && !fields.contains_key("<<")
                                    && !fields.contains_key("packages"),
                                "ambiguous registry declaration"
                            );
                            for scope in fields
                                .get("scopes")
                                .and_then(Value::as_sequence)
                                .context("missing registry scopes")?
                            {
                                self.route(scope.as_str().context("invalid registry scope")?, key)?;
                            }
                        }
                    }
                }
                (false, k) if k.ends_with(":registry") => self.route(
                    k.trim_end_matches(":registry"),
                    value.as_str().unwrap_or(""),
                )?,
                _ => (),
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Manager {
    Npm,
    Pnpm,
    Yarn,
}

pub(super) fn check<'a>(
    home: &Path,
    plan: &Effective,
    names: impl IntoIterator<Item = (&'a str, bool)>,
    manager: Manager,
) -> Result<()> {
    let yarn = manager == Manager::Yarn;
    let mut routes = Routes::default();
    let mut files = BTreeSet::new();
    // Parents may carry a workspace or scope mapping even when the selected
    // sandbox project is just a package in a monorepo.
    for dir in plan.cwd.ancestors().chain([home]) {
        files.insert((dir.join(".npmrc"), 0));
        if yarn {
            files.insert((dir.join(".yarnrc.yml"), 2));
        } else if manager == Manager::Pnpm {
            for name in [".pnpmfile.cjs", ".pnpmfile.mjs"] {
                ensure!(
                    !config::literal(&dir.join(name))?.try_exists()?,
                    "custom pnpm hook makes registry routing ambiguous"
                );
            }
            files.insert((dir.join("pnpm-workspace.yaml"), 1));
        }
    }
    for dir in ["/private/etc", "/usr/local/etc", "/opt/homebrew/etc"] {
        files.insert((Path::new(dir).join("npmrc"), 0));
    }
    if let Some(node) = crate::node::Node::discover(
        home,
        env::split_paths(&env::var_os("PATH").unwrap_or_default()),
    ) {
        if let Some(prefix) = node.binary.parent().and_then(Path::parent) {
            files.insert((prefix.join("etc/npmrc"), 0));
        }
    }
    if manager == Manager::Pnpm {
        let dir = env::var_os("PNPM_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| env::var_os("XDG_CONFIG_HOME").map(|d| PathBuf::from(d).join("pnpm")))
            .unwrap_or_else(|| home.join("Library/Preferences/pnpm"));
        files.insert((dir.join("config.yaml"), 1));
    }
    for (key, value) in env::vars_os() {
        let Some(key) = key.to_str() else { continue };
        let key = key.to_ascii_lowercase();
        match key.as_str() {
            "npm_config_userconfig" | "npm_config_globalconfig" => {
                let p = PathBuf::from(value);
                if p != Path::new("/dev/null") {
                    files.insert((p, 0));
                }
            }
            "npm_config_prefix" => {
                files.insert((PathBuf::from(value).join("etc/npmrc"), 0));
            }
            "npm_config_registry"
            | "pnpm_config_registry"
            | "yarn_npm_registry_server"
            | "yarn_registry" => {
                routes.route("", value.to_str().unwrap_or(""))?;
            }
            "yarn_rc_filename" if yarn => ensure!(
                value == ".yarnrc.yml",
                "custom Yarn RC filename is ambiguous"
            ),
            key if ["npm_config_", "pnpm_config_", "yarn_"]
                .iter()
                .any(|prefix| key.starts_with(prefix))
                && (key.contains("registr")
                    || key.contains("npm_scopes")
                    || key.contains("config_include")
                    || key.contains("pnpmfile")
                    || key == "yarn_plugins") =>
            {
                bail!("unsupported registry environment override")
            }
            _ => (),
        }
    }
    for (path, kind) in files {
        if let Some(bytes) = read_file(&path, plan, 1024 * 1024)? {
            let data = std::str::from_utf8(&bytes).context("non-UTF-8 registry configuration")?;
            if kind == 0 {
                routes.ini(data)
            } else {
                routes.yaml(data, kind == 2)
            }
            .with_context(|| format!("inspect registry routing in {}", path.display()))?;
        }
    }
    for (name, explicit) in names {
        routes.check(name, explicit)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const PUBLIC: &str = "https://registry.npmjs.org/";

    #[test]
    fn scoped_names_need_provenance_and_private_routes_cannot_be_relaxed() {
        let mut routes = Routes::default();
        assert!(routes.check("@company/internal", false).is_err());
        assert!(routes.check("@company/internal", true).is_ok());
        routes.ini("@company:registry=https://private.invalid/\n//private.invalid/:_authToken=never-print").unwrap();
        routes.route("@company", PUBLIC).unwrap();
        for explicit in [false, true] {
            assert!(routes.check("@company/internal", explicit).is_err())
        }
        assert!(routes.check("is-number", false).is_ok());
    }
    #[test]
    fn both_pnpm_routing_forms_and_yarn_scopes_are_recognized() {
        for (yaml, yarn) in [
            (
                "registries: {'@company': 'https://private.invalid', default: 'https://registry.npmjs.org/'}",
                false,
            ),
            (
                "registries: {'https://private.invalid/': {scopes: ['@company']}}",
                false,
            ),
            (
                "npmScopes: {company: {npmRegistryServer: 'https://private.invalid'}}",
                true,
            ),
            (
                "npmScopes: {company: {npmRegistryServer: '${REGISTRY}'}}",
                true,
            ),
        ] {
            let mut routes = Routes::default();
            routes.yaml(yaml, yarn).unwrap();
            assert!(routes.check("@company/internal", false).is_err());
            assert!(routes.check("public", false).is_ok());
        }
        let mut routes = Routes::default();
        routes.route("", "https://private.invalid").unwrap();
        routes
            .ini("@public:registry=https://registry.npmjs.org/")
            .unwrap();
        assert!(routes.check("@public/example", false).is_ok());
        assert!(routes.check("internal", false).is_err());
        assert!(routes.yaml("include: {./more.yaml: '*'}", false).is_err());
    }

    #[test]
    fn both_install_paths_refuse_before_contacting_the_broker() {
        use super::super::{self as cache, yarn};
        use std::sync::atomic::Ordering;
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let repo = home.join("project");
        fs::create_dir(&repo).unwrap();
        fs::write(
            home.join(".npmrc"),
            "@company:registry=https://private.invalid/\n",
        )
        .unwrap();
        let plan = Effective::baseline(repo.clone(), repo.clone());
        let bin = env::current_exe().unwrap();
        let yarn = yarn::Yarn {
            script: bin.clone(),
            version: "4.9.2".parse().unwrap(),
        };
        let sri = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [0u8; 64]);
        fs::write(repo.join("pnpm-lock.yaml"),format!("lockfileVersion: '9.0'\npackages:\n  '@company/internal@1.0.0':\n    resolution: {{integrity: 'sha512-{sri}'}}")).unwrap();
        fs::write(repo.join("yarn.lock"),format!("__metadata: {{version: 8, cacheKey: '10c0'}}\n'@company/internal@npm:1.0.0':\n  resolution: '@company/internal@npm:1.0.0'\n  checksum: '10c0/{}'","0".repeat(128))).unwrap();
        let before = crate::registry::UPSTREAM_REQUESTS.load(Ordering::Relaxed);
        let pnpm = cache::Plan::new(&home, &plan, &bin).and_then(|p| p.prepare(&repo, &bin, true));
        let berry =
            yarn::Plan::new(&home, &plan, &yarn).and_then(|p| p.prepare(&repo, &yarn, &bin, true));
        for result in [pnpm, berry] {
            assert!(
                format!("{:#}", result.unwrap_err())
                    .contains("private or unresolved registry route")
            );
        }
        assert_eq!(
            crate::registry::UPSTREAM_REQUESTS.load(Ordering::Relaxed),
            before
        );
        assert!(!cache::root(&home).exists());
    }
}
