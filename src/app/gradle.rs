use anyhow::{Result, ensure};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

pub(super) fn sdk_directories(root: &Path) -> Result<Vec<PathBuf>> {
    let mut directories = vec![root.to_owned()];
    for name in ["platforms", "build-tools"] {
        let dir = root.join(name);
        ensure!(
            dir.is_dir() && crate::policy::canonical(&dir)? == dir,
            "expected an SDK directory at {} without a symlink",
            dir.display()
        );
        directories.push(dir);
    }
    Ok(directories)
}

pub(super) fn launcher(program: &Path) -> bool {
    matches!(
        program.file_name().and_then(OsStr::to_str),
        Some("gradle" | "gradlew")
    )
}

pub(super) fn worker_launcher(scratch: &Path) -> Result<Vec<OsString>> {
    let dir = scratch.join("gradle-agent");
    std::fs::create_dir(&dir)?;
    for (name, contents) in [
        ("launch.sh", include_str!("gradle/launch.sh")),
        ("WorkerAgent.java", include_str!("gradle/WorkerAgent.java")),
        (
            "PrivateTransport.java",
            include_str!("gradle/PrivateTransport.java"),
        ),
    ] {
        std::fs::write(dir.join(name), contents)?;
    }
    Ok(vec![
        "/bin/sh".into(),
        dir.join("launch.sh").into_os_string(),
        dir.into_os_string(),
    ])
}

// The Gradle 9 launcher starts at -Xms64m. Match the launcher's immutable JVM
// arguments to the requested build JVM so --no-daemon can reuse this process.
const JVM_ARGS: &str = "-Xms64m -Xmx2g --enable-native-access=ALL-UNNAMED";

// Use the same agent argument for the client VM, the requested build VM and
// each forked Test JVM. Gradle compares the first two before reusing a process.
pub(super) fn agent_argument(scratch: &Path) -> OsString {
    let mut arg = OsString::from("-javaagent:");
    arg.push(scratch.join("gradle-agent/worker.jar"));
    arg.push("=");
    arg.push(scratch.join("gradle-ipc"));
    arg
}

pub(super) fn arguments(agent: Option<&OsStr>) -> [OsString; 4] {
    let mut vm = OsString::from(format!("-Dorg.gradle.jvmargs={JVM_ARGS}"));
    if let Some(agent) = agent {
        vm.push(" ");
        vm.push(agent);
    }
    [
        "--offline".into(),
        "--no-daemon".into(),
        "--no-watch-fs".into(),
        vm,
    ]
}

pub(super) fn environment(home: &Path, tmp: &Path) -> Vec<OsString> {
    vec![
        format!("JAVA_OPTS={JVM_ARGS}").into(),
        format!(
            "JAVA_TOOL_OPTIONS=-Djava.net.preferIPv4Stack=true -Duser.home={} -Djava.io.tmpdir={}",
            home.display(),
            tmp.display()
        )
        .into(),
        super::binding("GRADLE_USER_HOME", home.join(".gradle").as_os_str()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn sdk_listing_rejects_redirected_package_directories() {
        let tmp = tempfile::tempdir().unwrap();
        let sdk = crate::policy::canonical(tmp.path()).unwrap().join("sdk");
        fs::create_dir_all(sdk.join("platforms")).unwrap();
        symlink(tmp.path(), sdk.join("build-tools")).unwrap();
        assert!(sdk_directories(&sdk).is_err());
    }
}
