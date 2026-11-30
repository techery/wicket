use anyhow::Result;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

pub fn executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

pub struct Node {
    pub binary: PathBuf,
    pub npm: PathBuf,
}

impl Node {
    pub fn discover(home: &Path, path: impl Iterator<Item = PathBuf>) -> Option<Self> {
        let mise = home.join(".local/share/mise/installs/node");
        let nvm = home.join(".nvm/versions/node");
        let roots = [mise.as_path(), nvm.as_path()];
        for bin in path.chain(std::iter::once(mise.join("global/bin"))) {
            let Some(prefix) = bin.parent() else { continue };
            if bin.file_name().is_none_or(|v| v != "bin")
                || !prefix.parent().is_some_and(|p| roots.contains(&p))
            {
                continue;
            }
            let Ok(prefix) = prefix.canonicalize() else {
                continue;
            };
            if !prefix.parent().is_some_and(|p| roots.contains(&p)) {
                continue;
            }
            let binary = prefix.join("bin/node");
            let npm = prefix.join("lib/node_modules/npm");
            if executable(&binary)
                && binary.canonicalize().ok().as_ref() == Some(&binary)
                && npm.canonicalize().ok().as_ref() == Some(&npm)
                && executable(&npm.join("bin/npm-cli.js"))
            {
                return Some(Self { binary, npm });
            }
        }
        None
    }

    pub fn link_commands(&self, bin: &Path) -> Result<()> {
        fs::create_dir(bin)?;
        symlink(&self.binary, bin.join("node"))?;
        for name in ["npm", "npx"] {
            symlink(self.npm.join(format!("bin/{name}-cli.js")), bin.join(name))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn local_paths_and_redirected_version_aliases_cannot_grant_external_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().canonicalize().unwrap();
        let outside = home.join("arbitrary");
        let bin = outside.join("bin");
        let npm = outside.join("lib/node_modules/npm/bin");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&npm).unwrap();
        for file in [bin.join("node"), npm.join("npm-cli.js")] {
            fs::write(&file, b"").unwrap();
            fs::set_permissions(file, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let store = home.join(".local/share/mise/installs/node");
        fs::create_dir_all(&store).unwrap();
        symlink(&outside, store.join("global")).unwrap();
        assert!(Node::discover(&home, [bin].into_iter()).is_none());
        fs::rename(&outside, store.join("24")).unwrap();
        assert!(Node::discover(&home, [store.join("24/bin")].into_iter()).is_some());
    }
}
