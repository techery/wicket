//! Install the interactive hook without evaluating any user startup file.
use crate::config::{Personal, literal, personal_dir, trusted};
use anyhow::{Context, Result, ensure};
use std::{
    ffi::OsStr,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};
use toml_edit::{Array, DocumentMut, Item, Table, value};

// .profile may also be read by a POSIX shell. Evaluate Bash/Zsh-specific
// initialization only after identifying an interactive Bash or Zsh.
const HOOK: &str = r#"case $- in *i*) if [ -n "${BASH_VERSION:-}${ZSH_VERSION:-}" ] && [ -x "$HOME/.local/share/wicket/shims/wicket" ]; then eval "$("$HOME/.local/share/wicket/shims/wicket" shell init)"; fi ;; esac # wicket setup"#;

#[derive(Clone, Copy)]
enum Shell {
    Bash,
    Zsh,
    Both,
}

const HELP: &str = "\
Install Wicket integration for interactive shells

Usage: wicket setup [--shell SHELL]

Options:
      --shell SHELL  Shell startup files to configure [default: both] [possible values: bash, zsh, both]
  -h, --help         Print help
";

pub struct Setup {
    shell: Shell,
}

impl Setup {
    /// The options after `wicket setup`. `None` when the help was asked for
    /// and printed.
    pub fn parse(args: &[std::ffi::OsString]) -> Result<Option<Self>> {
        use lexopt::Arg::{Long, Short};
        let mut shell = Shell::Both;
        let mut parser = lexopt::Parser::from_args(args.iter().cloned());
        while let Some(arg) = parser.next()? {
            match arg {
                Long("shell") => {
                    let value = parser.value()?;
                    shell = match value.to_str() {
                        Some("bash") => Shell::Bash,
                        Some("zsh") => Shell::Zsh,
                        Some("both") => Shell::Both,
                        _ => anyhow::bail!("--shell takes bash, zsh or both, got {value:?}"),
                    };
                }
                Long("help") | Short('h') => {
                    print!("{HELP}");
                    return Ok(None);
                }
                other => return Err(other.unexpected().into()),
            }
        }
        Ok(Some(Self { shell }))
    }

    pub fn install(&self, home: &Path, zdotdir: Option<&OsStr>) -> Result<()> {
        let mut files = Vec::new();
        if matches!(self.shell, Shell::Bash | Shell::Both) {
            files.push(home.join(".bashrc"));
            let mut login = home.join(".bash_profile");
            for name in [".bash_profile", ".bash_login", ".profile"] {
                let path = home.join(name);
                if exists(&path)? {
                    login = path;
                    break;
                }
            }
            files.push(login);
        }
        if matches!(self.shell, Shell::Zsh | Shell::Both) {
            let dir = zdotdir
                .filter(|s| !s.is_empty())
                .map(Path::new)
                .unwrap_or(home);
            ensure!(
                dir.is_absolute() && dir.is_dir(),
                "ZDOTDIR must be an existing absolute directory"
            );
            files.push(dir.join(".zshrc"));
        }
        let dir = trusted(&personal_dir(home))?;
        fs::create_dir_all(&dir)?;
        // Serialize installers on the stable directory, including when config.toml is replaced.
        let lock = File::open(&dir)?;
        rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive)?;
        for path in &files {
            literal(path).with_context(|| format!("To manage a linked startup file manually, add `source <(wicket shell init)` in your Bash or Zsh settings instead of editing {}", path.display()))?;
            if exists(path)? {
                let m = fs::symlink_metadata(path)?;
                ensure!(
                    m.is_file() && m.nlink() == 1,
                    "expected a regular startup file: {}",
                    path.display()
                );
            }
        }
        configure_wrappers(home)?;
        super::sync_wrappers(home, true)?;
        for path in files {
            let added =
                append_hook(&path).with_context(|| format!("configure {}", path.display()))?;
            println!(
                "{} {}",
                if added {
                    "Updated"
                } else {
                    "Already configured"
                },
                path.display()
            );
        }
        println!("Open a new interactive shell to activate these settings.");
        Ok(())
    }
}

fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error).with_context(|| format!("inspect {}", path.display())),
    }
}

fn configure_wrappers(home: &Path) -> Result<()> {
    // Validate the existing policy and its file type before editing it.
    Personal::load(home)?;
    // Edit a linked settings file in place, keeping the link.
    let path = trusted(&personal_dir(home).join("config.toml"))?;
    let dir = path.parent().context("settings directory")?.to_owned();
    let existing = crate::config::read_text(&path)?;
    let mut doc: DocumentMut = existing.as_deref().unwrap_or("").parse()?;
    let shell = doc
        .entry("shell")
        .or_insert(Item::Table(Table::new()))
        .as_table_like_mut()
        .context("expected a shell table")?;
    if shell.contains_key("wrap") {
        return Ok(());
    }
    shell.insert(
        "wrap",
        value(["node", "npm", "npx"].into_iter().collect::<Array>()),
    );
    let mut tmp = wicket_fs::NamedTempFile::new_in(dir)?;
    if existing.is_some() {
        tmp.as_file()
            .set_permissions(fs::metadata(&path)?.permissions())?;
    }
    let text = doc.to_string();
    ensure!(text.len() <= 256 * 1024, "updated config exceeds 256 KiB");
    tmp.write_all(text.as_bytes())?;
    tmp.as_file().sync_all()?;
    if existing.is_some() {
        tmp.persist(path)?;
    } else {
        tmp.persist_noclobber(path)?;
    }
    Ok(())
}

fn append_hook(path: &Path) -> Result<bool> {
    let mut file = OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.nlink() == 1,
        "expected a regular file"
    );
    let mut old = Vec::new();
    file.read_to_end(&mut old)?;
    if old
        .split(|&b| b == b'\n')
        .any(|line| line == HOOK.as_bytes())
    {
        return Ok(false);
    }
    let separator = if old.is_empty() || old.ends_with(b"\n") {
        ""
    } else {
        "\n"
    };
    file.write_all(format!("{separator}{HOOK}\n").as_bytes())?;
    file.sync_data()?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::shim_dir;
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        process::Command,
    };

    fn new_home() -> (tempfile::TempDir, std::path::PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap().join("test user's home");
        fs::create_dir(&home).unwrap();
        (tmp, home)
    }

    #[test]
    fn fresh_setup_is_repeatable_and_uses_the_active_login_files() {
        let (_tmp, home) = new_home();
        let zdotdir = home.join("zsh config");
        fs::create_dir(&zdotdir).unwrap();
        fs::write(home.join(".profile"), b"# existing").unwrap();
        let setup = Setup { shell: Shell::Both };
        for _ in 0..2 {
            setup.install(&home, Some(zdotdir.as_os_str())).unwrap();
        }
        assert_eq!(
            Personal::load(&home).unwrap().wrappers(),
            ["node", "npm", "npx"]
        );
        assert!(!home.join(".bash_profile").exists());
        assert!(!home.join(".zshrc").exists());
        let profile = fs::read_to_string(home.join(".profile")).unwrap();
        assert_eq!(profile, format!("# existing\n{HOOK}\n"));
        assert_eq!(
            fs::read_to_string(zdotdir.join(".zshrc")).unwrap(),
            format!("{HOOK}\n")
        );
        let shims = shim_dir(&home);
        for name in ["wicket", "npm", "npx", "node"] {
            assert_eq!(
                fs::read_link(shims.join(name)).unwrap(),
                std::env::current_exe().unwrap().canonicalize().unwrap()
            );
        }

        // The unit-test executable is not a CLI. Supply the production init
        // script through the same "wicket shell init" interface to real shells.
        let cli = shims.join("wicket");
        fs::remove_file(&cli).unwrap();
        fs::write(
            &cli,
            format!(
                "#!/bin/sh\n[ \"$1 $2\" = 'shell init' ] || exit 2\ncat <<'INIT'\n{}\nINIT\n",
                include_str!("../../shell/init.sh")
            ),
        )
        .unwrap();
        fs::set_permissions(&cli, fs::Permissions::from_mode(0o700)).unwrap();
        for (program, flags) in [
            ("/bin/bash", &["--noprofile", "-ic"][..]),
            ("/bin/bash", &["--login", "-ic"][..]),
            ("/bin/zsh", &["-ic"][..]),
        ] {
            let out = Command::new(program)
                .args(flags)
                .arg("command -v npm && command -v node && command -v npx && command -v wicket")
                .env_clear()
                .env("HOME", &home)
                .env("ZDOTDIR", &zdotdir)
                .env("PATH", "/usr/bin:/bin")
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            let names: Vec<_> = ["npm", "node", "npx", "wicket"]
                .map(|name| shims.join(name).display().to_string())
                .into();
            assert_eq!(
                String::from_utf8(out.stdout)
                    .unwrap()
                    .lines()
                    .collect::<Vec<_>>(),
                names,
                "{program} {flags:?}"
            );
        }
        let test = Command::new("/bin/sh")
            .args(["-c", ". \"$HOME/.profile\"; test \"$PATH\" = /usr/bin:/bin"])
            .env_clear()
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin")
            .status()
            .unwrap();
        assert!(test.success());
    }

    #[test]
    fn existing_wrap_and_policy_are_preserved_including_explicit_opt_out() {
        for wrap in ["[]", "['yarn']"] {
            let (_tmp, home) = new_home();
            let dir = personal_dir(&home);
            fs::create_dir_all(&dir).unwrap();
            let path = dir.join("config.toml");
            let text = format!("shell = {{ wrap = {wrap} }} # local choice\n");
            fs::write(&path, &text).unwrap();
            Setup { shell: Shell::Zsh }.install(&home, None).unwrap();
            assert_eq!(fs::read_to_string(path).unwrap(), text);
            assert!(!home.join(".bashrc").exists());
            assert!(!shim_dir(&home).join("node").exists());
            assert_eq!(shim_dir(&home).join("yarn").exists(), wrap != "[]");
        }
    }

    #[test]
    fn adds_only_missing_wrappers_and_preserves_the_existing_login_file() {
        let (_tmp, home) = new_home();
        let dir = personal_dir(&home);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        fs::write(
            &path,
            "# policy\nshell = { strict_npm_ci = true }\n[defaults]\nnetwork='off' # keep\n",
        )
        .unwrap();
        fs::write(home.join(".bash_login"), "echo login\n").unwrap();
        Setup { shell: Shell::Bash }.install(&home, None).unwrap();
        let config = fs::read_to_string(path).unwrap();
        for text in ["# policy", "strict_npm_ci = true", "network='off' # keep"] {
            assert!(config.contains(text), "{config}");
        }
        assert!(home.join(".bash_login").exists());
        assert!(!home.join(".bash_profile").exists());
        assert!(!home.join(".zshrc").exists());
        assert_eq!(
            Personal::load(&home).unwrap().wrappers(),
            ["node", "npm", "npx"]
        );
    }

    #[test]
    fn linked_startup_files_leave_existing_content_untouched() {
        let (_tmp, home) = new_home();
        let dotfile = home.join("managed-zshrc");
        fs::write(&dotfile, "personal settings\n").unwrap();
        symlink(&dotfile, home.join(".zshrc")).unwrap();
        assert!(Setup { shell: Shell::Both }.install(&home, None).is_err());
        assert_eq!(fs::read_to_string(dotfile).unwrap(), "personal settings\n");
        assert!(!home.join(".bashrc").exists());
        assert!(!personal_dir(&home).join("config.toml").exists());
    }
}
