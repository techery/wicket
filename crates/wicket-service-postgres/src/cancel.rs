//! Cancel keys of the service's live sessions.
//!
//! A PostgreSQL client stops its running query by opening a second
//! connection and presenting the process id and secret key its session was
//! given at startup. The real key stays here. Each client gets a random key
//! of its own instead, and a cancel request is passed on, with the real key,
//! only when it presents a pair this service handed out.
//!
//! The process id is the real one: clients use it to recognise their own
//! notifications, and SQL reports it anyway.
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};
use tokio::sync::{Semaphore, SemaphorePermit};
use wicket_service::same_secret;

/// Cancel requests on their way upstream at once. More are dropped: a client
/// repeats a cancel that did not take effect.
const FORWARDS: usize = 4;

struct Entry {
    pid: u32,
    local: Vec<u8>,
    real: Vec<u8>,
    address: SocketAddr,
}

type Entries = Arc<Mutex<Vec<Entry>>>;

fn locked(entries: &Entries) -> MutexGuard<'_, Vec<Entry>> {
    entries.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) struct Registry {
    entries: Entries,
    forwards: Semaphore,
}

/// Where a cancel request goes, and the key the server expects.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Route {
    /// The address the session itself reached. A name can resolve to several
    /// servers, and only this one knows the process.
    pub(crate) address: SocketAddr,
    pub(crate) key: Vec<u8>,
}

/// One session's entry. Dropping it removes the entry, however the session
/// ends.
pub(crate) struct Registration {
    entries: Entries,
    pid: u32,
    local: Vec<u8>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        locked(&self.entries).retain(|entry| !(entry.pid == self.pid && entry.local == self.local));
    }
}

impl Registry {
    pub(crate) fn new() -> Self {
        Self {
            entries: Arc::default(),
            forwards: Semaphore::new(FORWARDS),
        }
    }

    /// Records a session and returns the key its client gets: `length`
    /// random bytes, different from the real key and from every other key
    /// handed out for that process id. `None` when the system has no
    /// randomness to give.
    pub(crate) fn register(
        &self,
        pid: u32,
        real: &[u8],
        address: SocketAddr,
        length: usize,
    ) -> Option<(Vec<u8>, Registration)> {
        let random = SystemRandom::new();
        let mut local = vec![0u8; length];
        let mut entries = locked(&self.entries);
        loop {
            random.fill(&mut local).ok()?;
            let taken = entries
                .iter()
                .any(|entry| entry.pid == pid && entry.local == local);
            if !taken && local != real {
                break;
            }
        }
        entries.push(Entry {
            pid,
            local: local.clone(),
            real: real.to_vec(),
            address,
        });
        let registration = Registration {
            entries: self.entries.clone(),
            pid,
            local: local.clone(),
        };
        Some((local, registration))
    }

    /// The session a cancel request means, if it presents a pair that was
    /// handed out. Every entry is compared, each in full.
    pub(crate) fn route(&self, pid: u32, key: &[u8]) -> Option<Route> {
        let mut found = None;
        for entry in locked(&self.entries).iter() {
            if (entry.pid == pid) & same_secret(&entry.local, key) {
                found = Some(Route {
                    address: entry.address,
                    key: entry.real.clone(),
                });
            }
        }
        found
    }

    /// Room to pass one request on, unless too many are on their way.
    pub(crate) fn permit(&self) -> Option<SemaphorePermit<'_>> {
        self.forwards.try_acquire().ok()
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        locked(&self.entries).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    #[test]
    fn a_client_key_is_random_of_the_asked_length_and_never_the_real_one() {
        let registry = Registry::new();
        let real = [1u8, 2, 3, 4];
        let (short, _short) = registry.register(77, &real, address(5432), 4).unwrap();
        let (long, _long) = registry.register(77, &real, address(5432), 32).unwrap();
        assert_eq!((short.len(), long.len()), (4, 32));
        assert_ne!(short, real);
        assert_ne!(long[..4], real);
        assert_eq!(registry.len(), 2);

        // Many sessions of one process id still get distinct keys.
        let mut held = Vec::new();
        let mut keys = std::collections::BTreeSet::new();
        for _ in 0..200 {
            let (key, registration) = registry.register(9, &real, address(5432), 4).unwrap();
            assert_ne!(key, real);
            assert!(keys.insert(key));
            held.push(registration);
        }
    }

    #[test]
    fn only_a_pair_that_was_handed_out_finds_its_session() {
        let registry = Registry::new();
        let (one, first) = registry.register(100, b"real-one", address(1), 4).unwrap();
        let (two, _second) = registry.register(100, b"real-two", address(2), 32).unwrap();
        let (three, _third) = registry.register(300, b"real-333", address(3), 4).unwrap();

        let route = |pid, key: &[u8]| registry.route(pid, key);
        assert_eq!(
            route(100, &one),
            Some(Route {
                address: address(1),
                key: b"real-one".to_vec()
            })
        );
        assert_eq!(route(100, &two).unwrap().address, address(2));
        assert_eq!(route(300, &three).unwrap().key, b"real-333");

        // The right key for another process, the real key, a prefix, a
        // longer key and an empty one all find nothing.
        assert_eq!(route(300, &one), None);
        assert_eq!(route(100, &three), None);
        assert_eq!(route(100, b"real-one"), None);
        assert_eq!(route(100, &two[..4]), None);
        assert_eq!(route(100, &[one.as_slice(), &[0]].concat()), None);
        assert_eq!(route(100, b""), None);
        assert_eq!(route(101, &one), None);

        // A session that has ended can no longer be cancelled.
        drop(first);
        assert_eq!(route(100, &one), None);
        assert!(route(100, &two).is_some());
        assert_eq!(registry.len(), 2);
    }

    #[test]
    fn only_a_few_requests_are_passed_on_at_once() {
        let registry = Registry::new();
        let held: Vec<_> = (0..FORWARDS).map(|_| registry.permit().unwrap()).collect();
        assert!(registry.permit().is_none());
        drop(held);
        assert!(registry.permit().is_some());
    }
}
