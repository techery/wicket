//! The dedicated PATH directory holds only managed symlinks. A shim can
//! never interpret its arguments as wicket options.
mod setup;
pub use setup::Setup;

use crate::config::{Personal, literal, shim_dir};
use anyhow::{Result, ensure};
use std::{
    env, fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
};

pub fn sync(home: &Path) -> Result<()> {
    sync_wrappers(home, false)
}

// A Homebrew upgrade replaces the keg but keeps opt/wicket stable.
fn launcher_path(executable: PathBuf) -> PathBuf {
    let prefix = executable
        .ancestors()
        .nth(3)
        .filter(|rack| rack.ends_with("Cellar/wicket") && executable.ends_with("bin/wicket"))
        .and_then(|rack| rack.parent()?.parent());
    if let Some(prefix) = prefix {
        let stable = prefix.join("opt/wicket/bin/wicket");
        if stable.canonicalize().ok().as_ref() == Some(&executable) {
            return stable;
        }
    }
    executable
}

fn sync_wrappers(home: &Path, include_launcher: bool) -> Result<()> {
    let config = Personal::load(home)?;
    let bin = launcher_path(env::current_exe()?.canonicalize()?);
    let dir = literal(&shim_dir(home))?;
    fs::create_dir_all(&dir)?;
    for name in config
        .wrappers()
        .iter()
        .map(String::as_str)
        .chain(include_launcher.then_some("wicket"))
    {
        let link = dir.join(name);
        match fs::read_link(&link) {
            Ok(target) => ensure!(target == bin, "unmanaged wrapper: {}", link.display()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Another sync may have just created the very same link.
                if let Err(error) = symlink(&bin, &link) {
                    if fs::read_link(&link).ok().as_ref() != Some(&bin) {
                        return Err(error.into());
                    }
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry.file_name() != "wicket"
            && fs::read_link(entry.path()).ok().as_ref() == Some(&bin)
            && !config
                .wrappers()
                .iter()
                .any(|n| Some(n.as_str()) == entry.file_name().to_str())
        {
            match fs::remove_file(entry.path()) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    if config.wrappers().is_empty() {
        println!(
            "No commands wrapped. Set [shell].wrap in your personal config and run wicket shell sync to enable wrappers."
        );
    } else {
        println!("{}: {}", dir.display(), config.wrappers().join(", "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::personal_dir;

    #[test]
    fn brewed_shims_follow_upgrades_only_through_the_matching_opt_link() {
        let tmp = tempfile::tempdir().unwrap();
        let prefix = tmp.path().canonicalize().unwrap();
        fs::create_dir_all(prefix.join("opt")).unwrap();
        let opt = prefix.join("opt/wicket");
        let stable = opt.join("bin/wicket");
        for version in ["1", "2"] {
            let keg = prefix.join("Cellar/wicket").join(version);
            fs::create_dir_all(keg.join("bin")).unwrap();
            let binary = keg.join("bin/wicket");
            fs::write(&binary, version).unwrap();
            assert_eq!(launcher_path(binary.clone()), binary);
            if version == "2" {
                fs::remove_file(&opt).unwrap();
            }
            symlink(&keg, &opt).unwrap();
            assert_eq!(launcher_path(binary), stable);
            assert_eq!(fs::read_to_string(&stable).unwrap(), version);
        }
    }

    #[test]
    fn sync_is_idempotent_and_only_removes_its_own_disabled_links() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let config_dir = personal_dir(&home);
        fs::create_dir_all(&config_dir).unwrap();
        let config = config_dir.join("config.toml");
        fs::write(&config, "[shell]\nwrap=['node', 'npm']").unwrap();

        sync(&home).unwrap();
        let shims = shim_dir(&home);
        let binary = env::current_exe().unwrap().canonicalize().unwrap();
        let unrelated = shims.join("local-tool");
        symlink("/bin/sh", &unrelated).unwrap();
        sync(&home).unwrap();
        assert_eq!(fs::read_link(shims.join("node")).unwrap(), binary);
        assert_eq!(fs::read_link(shims.join("npm")).unwrap(), binary);

        fs::write(&config, "[shell]\nwrap=['node']").unwrap();
        sync(&home).unwrap();
        assert!(shims.join("node").exists());
        assert!(
            shims
                .join("npm")
                .symlink_metadata()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
        );
        assert_eq!(fs::read_link(&unrelated).unwrap(), Path::new("/bin/sh"));
        fs::write(&config, "[shell]\nwrap=['local-tool']").unwrap();
        assert!(sync(&home).is_err());
        assert_eq!(fs::read_link(unrelated).unwrap(), Path::new("/bin/sh"));
    }
}
