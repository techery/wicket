//! Local Unix sockets each forward to one destination from the validated profile.
use super::authority;
use anyhow::Result;
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::net::{TcpStream, UnixListener};

#[derive(Default)]
struct Counts {
    accepted: AtomicU64,
    connected: AtomicU64,
    failed: AtomicU64,
}

pub struct Relays {
    _dir: tempfile::TempDir,
    runtime: tokio::runtime::Runtime,
    pub sockets: BTreeMap<String, PathBuf>,
    counts: BTreeMap<String, Arc<Counts>>,
}
impl Relays {
    pub fn start(services: &BTreeMap<String, String>) -> Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("wicket-net-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/private/tmp")?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()?;
        let mut sockets = BTreeMap::new();
        let mut counts = BTreeMap::new();
        {
            let _enter = runtime.enter();
            for (name, dest) in services {
                let (_, port) = authority(dest)?;
                let base = dir.path().join(name);
                fs::create_dir(&base)?;
                let socket = base.join(format!(".s.PGSQL.{port}"));
                let listener = UnixListener::bind(&socket)?;
                sockets.insert(name.clone(), socket);
                let tally = Arc::new(Counts::default());
                counts.insert(name.clone(), tally.clone());
                let dest = dest.clone();
                let permits = Arc::new(tokio::sync::Semaphore::new(16));
                runtime.spawn(async move {
                    loop {
                        let Ok(permit) = permits.clone().acquire_owned().await else {
                            break;
                        };
                        let Ok((mut local, _)) = listener.accept().await else {
                            break;
                        };
                        tally.accepted.fetch_add(1, Relaxed);
                        let tally = tally.clone();
                        let target = dest.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Ok(Ok(mut remote)) = tokio::time::timeout(
                                Duration::from_secs(10),
                                TcpStream::connect(target),
                            )
                            .await
                            {
                                tally.connected.fetch_add(1, Relaxed);
                                let _ =
                                    tokio::io::copy_bidirectional(&mut local, &mut remote).await;
                            } else {
                                tally.failed.fetch_add(1, Relaxed);
                            }
                        });
                    }
                });
            }
        }
        Ok(Self {
            _dir: dir,
            runtime,
            sockets,
            counts,
        })
    }
    pub fn activity(&self) -> serde_json::Value {
        self.counts
            .iter()
            .map(|(name, counts)| {
                let activity = serde_json::json!({
                    "accepted": counts.accepted.load(Relaxed),
                    "connected": counts.connected.load(Relaxed),
                    "failed": counts.failed.load(Relaxed),
                });
                (name.clone(), activity)
            })
            .collect()
    }
    pub fn stop(self) {
        self.runtime.shutdown_timeout(Duration::from_secs(1));
    }
}
