//! Temporary files and directories that remove themselves.
//!
//! A name is a prefix and six random letters and digits. An entry is made
//! only where nothing has that name yet, so a taken name costs another try,
//! never someone else's file.
//!
//! * [`TempDir`]: a directory only this user can enter (0700), removed with
//!   everything in it when it is dropped.
//! * [`NamedTempFile`]: a file only this user can read and write (0600),
//!   removed when it is dropped unless it is renamed into place or kept.
//! * [`anonymous_file`]: a file whose name is removed as soon as it is made.
//!
//! `mkdtemp` and `mkstemp` replace every X at the end of a name, so a prefix
//! must not end in one.
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

/// A directory of this user's alone, removed with its contents on drop.
#[derive(Debug)]
pub struct TempDir {
    // Empty once `close` has removed the directory.
    path: PathBuf,
}

impl TempDir {
    /// Makes `parent/prefixXXXXXX` with mode 0700.
    pub fn new_in(parent: impl AsRef<Path>, prefix: &str) -> io::Result<Self> {
        let path = nix::unistd::mkdtemp(template(parent.as_ref(), prefix)?.as_path())?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Removes the directory now, and says whether that worked, which a
    /// drop cannot.
    pub fn close(mut self) -> io::Result<()> {
        fs::remove_dir_all(std::mem::take(&mut self.path))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if !self.path.as_os_str().is_empty() {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

/// A file with a name, removed on drop unless it is renamed into place or
/// kept.
#[derive(Debug)]
pub struct NamedTempFile {
    path: TempPath,
    file: File,
}

// The name of a temporary file, removed when this is dropped.
#[derive(Debug)]
struct TempPath(PathBuf);

impl TempPath {
    // Leaves the file under its name.
    fn keep(mut self) -> PathBuf {
        std::mem::take(&mut self.0)
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        if !self.0.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.0);
        }
    }
}

impl NamedTempFile {
    /// Makes `.tmpXXXXXX` in the system's directory for temporary files.
    pub fn new() -> io::Result<Self> {
        Self::new_in(std::env::temp_dir())
    }

    /// Makes `dir/.tmpXXXXXX` with mode 0600.
    pub fn new_in(dir: impl AsRef<Path>) -> io::Result<Self> {
        let (fd, path) = nix::unistd::mkstemp(template(dir.as_ref(), ".tmp")?.as_path())?;
        Ok(Self {
            path: TempPath(path),
            file: File::from(fd),
        })
    }

    /// Makes `dir/prefixXXXXXXsuffix` with mode 0600. `mkstemp` puts its
    /// random letters last, so here they are drawn before the file is made.
    pub fn with_suffix_in(dir: impl AsRef<Path>, prefix: &str, suffix: &str) -> io::Result<Self> {
        let dir = std::path::absolute(dir)?;
        for _ in 0..ATTEMPTS {
            let path = dir.join(format!("{prefix}{}{suffix}", random_letters()));
            let made = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path);
            match made {
                Ok(file) => {
                    return Ok(Self {
                        path: TempPath(path),
                        file,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "too many temporary files exist",
        ))
    }

    pub fn path(&self) -> &Path {
        &self.path.0
    }

    pub fn as_file(&self) -> &File {
        &self.file
    }

    pub fn as_file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    /// Opens the file again by its name, which must still lead to this file.
    pub fn reopen(&self) -> io::Result<File> {
        let again = OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.path())?;
        let (this, that) = (self.file.metadata()?, again.metadata()?);
        if (this.dev(), this.ino()) != (that.dev(), that.ino()) {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "the temporary file has been replaced",
            ));
        }
        Ok(again)
    }

    /// Renames the file to `to`, replacing whatever has that name. If that
    /// fails, the file is removed.
    pub fn persist(self, to: impl AsRef<Path>) -> io::Result<File> {
        fs::rename(self.path(), to)?;
        Ok(self.keep().0)
    }

    /// Renames the file to `to` unless something has that name already. If
    /// that fails, the file is removed.
    pub fn persist_noclobber(self, to: impl AsRef<Path>) -> io::Result<File> {
        rename_exclusive(self.path(), to.as_ref())?;
        Ok(self.keep().0)
    }

    /// Leaves the file where it is.
    pub fn keep(self) -> (File, PathBuf) {
        let Self { path, file } = self;
        (file, path.keep())
    }
}

impl Write for NamedTempFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// A file made in the system's directory for temporary files, whose name is
/// removed at once: the file goes when its last descriptor closes.
pub fn anonymous_file() -> io::Result<File> {
    let (fd, path) = nix::unistd::mkstemp(template(&std::env::temp_dir(), ".tmp")?.as_path())?;
    // Should the name stay, the file still serves; it is only left over.
    let _ = fs::remove_file(path);
    Ok(File::from(fd))
}

// The parent is made absolute, so that changing the working directory later
// cannot send the removal elsewhere.
fn template(parent: &Path, prefix: &str) -> io::Result<PathBuf> {
    Ok(std::path::absolute(parent)?.join(format!("{prefix}XXXXXX")))
}

// How many taken names `with_suffix_in` passes over before it gives up.
const ATTEMPTS: u32 = 1 << 16;

// Six letters and digits, as `mkstemp` would choose them. std keys each
// `RandomState` from the system's random source, so a name cannot be
// guessed in advance.
fn random_letters() -> String {
    use std::hash::{BuildHasher, Hasher, RandomState};
    const LETTERS: &[u8; 62] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut bits = RandomState::new().build_hasher().finish();
    (0..6)
        .map(|_| {
            let letter = LETTERS[(bits % 62) as usize];
            bits /= 62;
            char::from(letter)
        })
        .collect()
}

// A rename that refuses to replace an existing name. Where the file system
// cannot rename that way, a second link takes the name, which fails just as
// well when the name is taken, and the first link goes.
fn rename_exclusive(from: &Path, to: &Path) -> io::Result<()> {
    use rustix::{
        fs::{CWD, RenameFlags, renameat_with},
        io::Errno,
    };
    match renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE) {
        Err(Errno::INVAL | Errno::NOSYS) => {}
        renamed => return renamed.map_err(io::Error::from),
    }
    fs::hard_link(from, to)?;
    let _ = fs::remove_file(from);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{io::Read, os::unix::fs::PermissionsExt};

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    // The prefix, then six letters and digits, then the suffix.
    fn named(path: &Path, prefix: &str, suffix: &str) -> bool {
        let name = path.file_name().unwrap().to_str().unwrap();
        name.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(suffix))
            .is_some_and(|middle| {
                middle.len() == 6 && middle.bytes().all(|b| b.is_ascii_alphanumeric())
            })
    }

    #[test]
    fn a_directory_is_private_carries_its_prefix_and_goes_with_its_contents() {
        let dir = TempDir::new_in(std::env::temp_dir(), "wicket-fs-").unwrap();
        let path = dir.path().to_owned();
        assert!(named(&path, "wicket-fs-", ""), "{path:?}");
        assert_eq!(
            path.parent(),
            Some(std::path::absolute(std::env::temp_dir()).unwrap().as_path())
        );
        assert_eq!(mode(&path), 0o700);
        fs::create_dir(path.join("nested")).unwrap();
        fs::write(path.join("nested/file"), b"x").unwrap();
        drop(dir);
        assert!(!path.exists());
    }

    #[test]
    fn closing_a_directory_reports_a_removal_that_fails() {
        let dir = TempDir::new_in(std::env::temp_dir(), "wicket-fs-").unwrap();
        fs::write(dir.path().join("file"), b"x").unwrap();
        let path = dir.path().to_owned();
        dir.close().unwrap();
        assert!(!path.exists());
        let gone = TempDir::new_in(std::env::temp_dir(), "wicket-fs-").unwrap();
        fs::remove_dir(gone.path()).unwrap();
        assert_eq!(gone.close().unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn a_named_file_is_private_and_goes_on_drop_unless_kept_or_renamed() {
        let dir = TempDir::new_in(std::env::temp_dir(), "wicket-fs-").unwrap();
        let mut file = NamedTempFile::new_in(dir.path()).unwrap();
        assert!(named(file.path(), ".tmp", ""), "{:?}", file.path());
        assert_eq!(file.path().parent(), Some(dir.path()));
        assert_eq!(mode(file.path()), 0o600);
        file.write_all(b"first").unwrap();
        let first = file.path().to_owned();
        drop(file);
        assert!(!first.exists());

        let mut file = NamedTempFile::new_in(dir.path()).unwrap();
        file.write_all(b"kept").unwrap();
        let (_, kept) = file.keep();
        assert_eq!(fs::read(&kept).unwrap(), b"kept");

        let mut file = NamedTempFile::new_in(dir.path()).unwrap();
        file.write_all(b"renamed").unwrap();
        let from = file.path().to_owned();
        file.persist(&kept).unwrap();
        assert!(!from.exists());
        assert_eq!(fs::read(&kept).unwrap(), b"renamed");
        assert_eq!(mode(&kept), 0o600);
    }

    #[test]
    fn a_rename_that_must_not_replace_leaves_the_existing_file_alone() {
        let dir = TempDir::new_in(std::env::temp_dir(), "wicket-fs-").unwrap();
        let target = dir.path().join("target");
        let mut file = NamedTempFile::new_in(dir.path()).unwrap();
        file.write_all(b"new").unwrap();
        file.persist_noclobber(&target).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");

        let mut file = NamedTempFile::new_in(dir.path()).unwrap();
        file.write_all(b"newer").unwrap();
        let from = file.path().to_owned();
        let error = file.persist_noclobber(&target).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert!(!from.exists());
    }

    #[test]
    fn a_suffix_follows_the_random_letters() {
        let dir = TempDir::new_in(std::env::temp_dir(), "wicket-fs-").unwrap();
        let file = NamedTempFile::with_suffix_in(dir.path(), "run-", ".jsonl").unwrap();
        assert!(named(file.path(), "run-", ".jsonl"), "{:?}", file.path());
        assert_eq!(mode(file.path()), 0o600);
        let other = NamedTempFile::with_suffix_in(dir.path(), "run-", ".jsonl").unwrap();
        assert_ne!(file.path(), other.path());
    }

    #[test]
    fn reopening_finds_the_same_file_and_refuses_one_put_in_its_place() {
        let dir = TempDir::new_in(std::env::temp_dir(), "wicket-fs-").unwrap();
        let file = NamedTempFile::with_suffix_in(dir.path(), "probe-", ".html").unwrap();
        file.reopen()
            .unwrap()
            .write_all(b"through the name")
            .unwrap();
        let mut text = String::new();
        file.as_file().read_to_string(&mut text).unwrap();
        assert_eq!(text, "through the name");
        fs::remove_file(file.path()).unwrap();
        fs::write(file.path(), b"another file").unwrap();
        assert_eq!(file.reopen().unwrap_err().kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn an_anonymous_file_has_no_name_left() {
        let mut file = anonymous_file().unwrap();
        assert_eq!(file.metadata().unwrap().nlink(), 0);
        file.write_all(b"unnamed").unwrap();
        io::Seek::rewind(&mut file).unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        assert_eq!(text, "unnamed");
    }
}
