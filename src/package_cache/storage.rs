use anyhow::{Context, Result, ensure};
use rustix::fs::{CloneFlags, fclonefileat};
use std::{
    fs::{self, File},
    io::{self, ErrorKind},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};
pub(super) fn private_dir(dir: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    Ok(())
}
/// Only a complete directory becomes addressable by the final cache key.
pub(super) fn publish_dir(dest: &Path, populate: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    let work = wicket_fs::TempDir::new_in(dest.parent().context("cache entry parent")?, ".tmp")?;
    // The entry keeps the mode a new directory gets, so it is made inside
    // the private temporary directory instead of being that directory.
    let stage = work.path().join("entry");
    fs::create_dir(&stage)?;
    populate(&stage)?;
    fs::rename(&stage, dest).context("publish cache entry")?;
    Ok(())
}

// A damaged cache may contain a symlink, directory or FIFO. Validate the
// opened descriptor before reading it; inspecting a pathname first can race.
pub(super) fn regular_file(path: &Path) -> io::Result<File> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "expected a regular file",
        ));
    }
    Ok(file)
}

pub(crate) fn clone_file(src: &Path, dst: &Path) -> Result<bool> {
    let mut source = regular_file(src)?;
    let meta = source.metadata()?;
    let parent = File::open(dst.parent().context("clone parent")?)?;
    match fclonefileat(
        &source,
        &parent,
        dst.file_name().context("clone name")?,
        CloneFlags::NOOWNERCOPY,
    ) {
        Ok(()) => Ok(true),
        Err(rustix::io::Errno::XDEV | rustix::io::Errno::NOTSUP) => {
            let mut dest = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(dst)?;
            io::copy(&mut source, &mut dest)?;
            dest.set_permissions(fs::Permissions::from_mode(
                meta.permissions().mode() & 0o777,
            ))?;
            Ok(false)
        }
        Err(e) => Err(e.into()),
    }
}
pub(super) fn copy_tree(src: &Path, dst: &Path) -> Result<(usize, usize)> {
    private_dir(dst)?;
    let mut counts = (0, 0);
    for entry in fs::read_dir(src)? {
        let e = entry?;
        let target = dst.join(e.file_name());
        let ty = e.file_type()?;
        if ty.is_dir() {
            let (a, b) = copy_tree(&e.path(), &target)?;
            counts.0 += a;
            counts.1 += b;
        } else {
            ensure!(ty.is_file(), "special entry in pristine seed");
            if clone_file(&e.path(), &target)? {
                counts.0 += 1
            } else {
                counts.1 += 1
            }
        }
    }
    Ok(counts)
}

// The native pnpm 12 store uses v11 CAFS and a SQLite index. Keep only
// pristine file content and the clean index, never the virtual store or build output.
pub(super) fn seal(work: &Path, stage: &Path, cache: &Path) -> Result<()> {
    let from = work.join("store/v11");
    for suffix in ["-wal", "-journal"] {
        let path = from.join(format!("index.db{suffix}"));
        match fs::symlink_metadata(&path) {
            Ok(m) => ensure!(
                m.is_file() && m.len() == 0,
                "pnpm index contains an invalid or pending transaction file: {path:?}"
            ),
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e).with_context(|| format!("inspect {path:?}")),
        }
    }
    let to = stage.join("store/v11");
    private_dir(&to)?;
    let shared = cache.join("files");
    private_dir(&shared)?;
    let files = from.join("files");
    let mut list = Vec::new();
    if files.try_exists()? {
        for prefix in fs::read_dir(files)? {
            let prefix = prefix?;
            ensure!(prefix.file_type()?.is_dir(), "invalid CAFS prefix");
            for entry in fs::read_dir(prefix.path())? {
                let entry = entry?;
                let id = format!(
                    "{}{}",
                    prefix.file_name().to_string_lossy(),
                    entry.file_name().to_string_lossy()
                );
                let (bucket, name) = object_path(&id)?;
                ensure!(
                    prefix.file_name() == bucket
                        && entry.file_name() == name
                        && entry.file_type()?.is_file(),
                    "invalid CAFS entry"
                );
                let shared_dir = shared.join(bucket);
                private_dir(&shared_dir)?;
                let master = shared_dir.join(name);
                if !master.try_exists()? {
                    let tmp = wicket_fs::TempDir::new_in(&shared_dir, ".tmp")?;
                    let stage = tmp.path().join("object");
                    clone_file(&entry.path(), &stage)?;
                    fs::rename(stage, master)?;
                }
                list.push(id);
            }
        }
    }
    fs::write(stage.join("objects.json"), serde_json::to_vec(&list)?)?;
    if from.join("index.db").try_exists()? {
        clone_file(&from.join("index.db"), &to.join("index.db"))?;
    }
    // pnpm writes an origin-specific mirror. Rebind only metadata that our
    // loopback broker fetched anonymously from the fixed public HTTPS origin.
    for kind in ["metadata", "metadata-full"] {
        let dir = work.join("metadata/v12").join(kind);
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        for entry in entries {
            let e = entry?;
            ensure!(
                e.file_type()?.is_dir()
                    && e.file_name()
                        .to_string_lossy()
                        .starts_with("http%3A+127.0.0.1+"),
                "unexpected seed metadata origin"
            );
            copy_tree(
                &e.path(),
                &stage
                    .join("metadata/v12")
                    .join(kind)
                    .join("https%3A+registry.npmjs.org"),
            )?;
        }
    }
    Ok(())
}

fn object_path(id: &str) -> Result<(&str, &str)> {
    let hash = id.strip_suffix("-exec").unwrap_or(id);
    ensure!(
        hash.len() == 128 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid pnpm content address"
    );
    Ok(id.split_at(2))
}

pub(super) fn materialize(seed: &Path, cache: &Path, dest: &Path) -> Result<(usize, usize)> {
    let mut counts = (0, 0);
    for part in ["store", "metadata"] {
        if seed.join(part).is_dir() {
            let (a, b) = copy_tree(&seed.join(part), &dest.join(part))?;
            counts.0 += a;
            counts.1 += b;
        }
    }
    let files = dest.join("store/v11/files");
    let objects: Vec<String> = serde_json::from_reader(File::open(seed.join("objects.json"))?)?;
    for id in objects {
        let (prefix, name) = object_path(&id)?;
        let target = files.join(prefix);
        private_dir(&target)?;
        let local = target.join(name);
        let cloned = clone_file(&cache.join("files").join(prefix).join(name), &local)?;
        ensure!(
            sha512_file(&local)? == id.strip_suffix("-exec").unwrap_or(&id),
            "damaged pnpm content object; use wicket cache prune and warm the cache again"
        );
        if cloned {
            counts.0 += 1;
        } else {
            counts.1 += 1;
        }
    }
    Ok(counts)
}

pub(super) fn lock(root: &Path, exclusive: bool) -> Result<File> {
    if exclusive {
        private_dir(root)?;
    }
    // prune removes only the versioned subdirectory, so this inode stays stable.
    let lock = File::open(root)?;
    use rustix::fs::{FlockOperation, flock};
    flock(
        &lock,
        if exclusive {
            FlockOperation::LockExclusive
        } else {
            FlockOperation::LockShared
        },
    )?;
    Ok(lock)
}

pub(super) fn sha512_file(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut f = regular_file(path)?;
    let mut hash = ring::digest::Context::new(&ring::digest::SHA512);
    let mut buf = [0; 65536];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    Ok(crate::hex::encode(hash.finish()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, symlink};
    #[test]
    fn seal_rejects_incomplete_transactions_and_materializes_a_clean_store() {
        let tmp = tempfile::tempdir().unwrap();
        let work = tmp.path().join("work");
        let cache = tmp.path().join("cache");
        let seed = tmp.path().join("seed");
        let store = work.join("store/v11");
        let hash = crate::hex::encode(ring::digest::digest(&ring::digest::SHA512, b"package"));
        let object = Path::new("files").join(&hash[..2]).join(&hash[2..]);
        fs::create_dir_all(store.join(&object).parent().unwrap()).unwrap();
        fs::write(store.join(&object), b"package").unwrap();
        fs::write(store.join("index.db"), b"index").unwrap();
        let origin = work.join("metadata/v12/metadata/http%3A+127.0.0.1+1234");
        fs::create_dir_all(&origin).unwrap();
        fs::write(origin.join("pkg.json"), b"{}").unwrap();

        let wal = store.join("index.db-wal");
        symlink("missing", &wal).unwrap();
        assert!(publish_dir(&seed, |stage| seal(&work, stage, &cache)).is_err());
        assert!(!seed.exists());
        fs::remove_file(&wal).unwrap();
        fs::write(&wal, b"uncheckpointed").unwrap();
        assert!(publish_dir(&seed, |stage| seal(&work, stage, &cache)).is_err());
        assert!(!seed.exists());
        fs::write(wal, b"").unwrap();
        publish_dir(&seed, |stage| seal(&work, stage, &cache)).unwrap();

        let dest = tmp.path().join("install");
        let (cloned, copied) = materialize(&seed, &cache, &dest).unwrap();
        assert_eq!(cloned + copied, 3);
        assert_eq!(fs::read(dest.join("store/v11/index.db")).unwrap(), b"index");
        assert_eq!(
            fs::read(dest.join("metadata/v12/metadata/https%3A+registry.npmjs.org/pkg.json"))
                .unwrap(),
            b"{}"
        );
        let local = dest.join("store/v11").join(&object);
        assert_eq!(fs::read(&local).unwrap(), b"package");
        fs::write(local, b"edited").unwrap();
        assert_eq!(fs::read(cache.join(&object)).unwrap(), b"package");
        fs::write(cache.join(&object), b"damaged cached bytes").unwrap();
        let error = materialize(&seed, &cache, &tmp.path().join("next")).unwrap_err();
        assert!(error.to_string().contains("damaged pnpm content object"));
    }

    #[test]
    fn independent_views_and_exclusive_destinations() {
        let tmp = tempfile::tempdir().unwrap();
        let a = tmp.path().join("a");
        let b = tmp.path().join("b");
        let original = vec![42u8; 1024 * 1024];
        fs::write(&a, &original).unwrap();
        clone_file(&a, &b).unwrap();
        assert_ne!(a.metadata().unwrap().ino(), b.metadata().unwrap().ino());
        fs::write(&b, "private mutation").unwrap();
        assert_eq!(fs::read(&a).unwrap(), original);
        assert!(clone_file(&a, &b).is_err());
        let alias = tmp.path().join("alias");
        symlink(&a, &alias).unwrap();
        assert!(clone_file(&alias, &tmp.path().join("other")).is_err());
    }
    #[test]
    fn interrupted_seed_population_is_invisible_and_retry_succeeds() {
        let tmp = tempfile::tempdir().unwrap();
        let seed = tmp.path().join("seed-key");
        let interrupted = publish_dir(&seed, |dir| {
            fs::write(dir.join("index"), b"partial")?;
            assert!(!seed.exists());
            anyhow::bail!("interrupted before publication")
        });
        assert!(interrupted.is_err() && !seed.exists());
        publish_dir(&seed, |dir| Ok(fs::write(dir.join("index"), b"complete")?)).unwrap();
        assert_eq!(fs::read(seed.join("index")).unwrap(), b"complete");
    }
    #[test]
    fn manifest_cannot_name_paths_outside_the_content_store() {
        for id in ["../secret", "/private/tmp", "a/b", &"x".repeat(128)] {
            assert!(object_path(id).is_err());
        }
        assert!(object_path(&format!("{}-exec", "a".repeat(128))).is_ok());
    }
}
