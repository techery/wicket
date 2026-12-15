//! What happens to each client command.
//!
//! The server's access control cannot restrict AUTH, HELLO or RESET, so those
//! are decided here: a pair the client chose is never passed on, and nothing
//! that would change or drop the connection's user gets through. Commands
//! that hand the client another server's address are refused, because the
//! command can reach this one endpoint only. What the user may do with keys
//! and commands stays with the server's ACL.
use crate::frame::{Capture, Decision, Policy};
use std::sync::Arc;

/// What the service presents upstream. The client never holds it.
pub(crate) struct Credential {
    /// The ACL user. `None` is the server's default user.
    pub user: Option<Vec<u8>>,
    pub password: Vec<u8>,
}

impl Credential {
    /// The command the service sends before it relays anything.
    pub(crate) fn auth(&self) -> Vec<Vec<u8>> {
        let mut argv = vec![b"AUTH".to_vec()];
        argv.extend(self.user.clone());
        argv.push(self.password.clone());
        argv
    }

    // HELLO takes a user and a password, never a password alone.
    fn pair(&self) -> [Vec<u8>; 2] {
        let user = self.user.clone().unwrap_or_else(|| b"default".to_vec());
        [user, self.password.clone()]
    }
}

/// The decisions for one connection.
pub(crate) struct Rules {
    credential: Option<Arc<Credential>>,
    // A gated endpoint adds the run's stand-in here, and whether the client
    // has shown it yet.
}

/// The client asked to be told another server's address in an error. Valkey
/// ignores a capability it does not know.
const REDIRECT: &[u8] = b"redirect";
const NO_REDIRECT: &[u8] = b"wicket-no-redirect";

const TOPOLOGY: [&[u8]; 5] = [b"SLOTS", b"SHARDS", b"NODES", b"REPLICAS", b"SLAVES"];

const BINARY_NAME: &str = "the command name is not printable ASCII";
const BINARY_SUBCOMMAND: &str = "the subcommand contains a NUL byte";

// The server compares option words as C strings: what follows a NUL byte is
// not looked at.
fn c_string(arg: &[u8]) -> &[u8] {
    arg.split(|&b| b == 0).next().unwrap_or_default()
}

// The subcommand of a container command, when it is one the server could
// match. The server compares these as C strings too, so one with a NUL byte
// or too long to have been captured is refused, not passed on unseen.
fn subcommand(argv: &[Vec<u8>], complete: bool) -> Result<Option<&[u8]>, Decision> {
    match argv.get(1) {
        Some(subcommand) if subcommand.contains(&0) => Err(Decision::Refuse(BINARY_SUBCOMMAND)),
        Some(subcommand) => Ok(Some(subcommand)),
        None if complete => Ok(None),
        None => Err(Decision::Refuse("the subcommand is too long to inspect")),
    }
}

impl Rules {
    pub(crate) fn new(credential: Option<Arc<Credential>>) -> Self {
        Self { credential }
    }

    // With no credential of its own, the service sends the pair that
    // succeeds exactly when the server's default user needs no password, as
    // a direct connection would find.
    fn pair(&self) -> [Vec<u8>; 2] {
        match &self.credential {
            Some(credential) => credential.pair(),
            None => [b"default".to_vec(), b"nopass".to_vec()],
        }
    }

    // Whatever the client presents, the connection authenticates as the
    // service's own user, and the server's `+OK` is the reply the client
    // expects. No AUTH leaves this function unchanged.
    fn auth(&self, argv: &[Vec<u8>], complete: bool) -> Decision {
        if !complete {
            return Decision::Refuse("AUTH is too long to inspect");
        }
        if !(2..=3).contains(&argv.len()) {
            return Decision::Refuse("AUTH takes a password, or a user and a password");
        }
        Decision::Replace(match &self.credential {
            Some(credential) => credential.auth(),
            None => [vec![b"AUTH".to_vec()], self.pair().to_vec()].concat(),
        })
    }

    // HELLO [version [AUTH user password] [SETNAME name]]. The options are
    // written out again in their own spelling, so the server cannot read
    // one where this function saw none.
    fn hello(&self, argv: &[Vec<u8>], complete: bool) -> Decision {
        if !complete {
            return Decision::Refuse("HELLO is too long to inspect");
        }
        if argv.len() <= 2 {
            return Decision::Forward;
        }
        let mut out = argv[..2].to_vec();
        let mut rest = &argv[2..];
        while let Some(option) = rest.first() {
            if option.eq_ignore_ascii_case(b"AUTH") && rest.len() >= 3 {
                out.push(b"AUTH".to_vec());
                out.extend(self.pair());
                rest = &rest[3..];
            } else if option.eq_ignore_ascii_case(b"SETNAME") && rest.len() >= 2 {
                out.push(b"SETNAME".to_vec());
                out.push(rest[1].clone());
                rest = &rest[2..];
            } else {
                return Decision::Refuse("HELLO takes AUTH and SETNAME options only");
            }
        }
        Decision::Replace(out)
    }

    fn client(&self, argv: &[Vec<u8>], complete: bool) -> Decision {
        let subcommand = match subcommand(argv, complete) {
            Ok(Some(subcommand)) => subcommand,
            Ok(None) => return Decision::Forward,
            Err(refusal) => return refusal,
        };
        if subcommand.eq_ignore_ascii_case(b"MAINT_NOTIFICATIONS") {
            // The server would push the addresses of other endpoints.
            return Decision::Refuse(
                "maintenance notifications carry addresses and are not relayed",
            );
        }
        if !subcommand.eq_ignore_ascii_case(b"CAPA") {
            return Decision::Forward;
        }
        if !complete {
            return Decision::Refuse("CLIENT CAPA is too long to inspect");
        }
        let mut out = argv.to_vec();
        let mut changed = false;
        for capability in &mut out[2..] {
            if c_string(capability).eq_ignore_ascii_case(REDIRECT) {
                *capability = NO_REDIRECT.to_vec();
                changed = true;
            }
        }
        if changed {
            Decision::Replace(out)
        } else {
            Decision::Forward
        }
    }

    fn cluster(argv: &[Vec<u8>], complete: bool) -> Decision {
        match subcommand(argv, complete) {
            Ok(Some(subcommand)) if TOPOLOGY.iter().any(|t| subcommand.eq_ignore_ascii_case(t)) => {
                Decision::Refuse("cluster topology is not relayed: this endpoint is one server")
            }
            Ok(_) => Decision::Forward,
            Err(refusal) => refusal,
        }
    }
}

impl Policy for Rules {
    fn capture(&mut self, name: &[u8]) -> Capture {
        match name {
            b"AUTH" | b"HELLO" | b"CLIENT" => Capture::All,
            b"CLUSTER" => Capture::First(1),
            _ => Capture::Name,
        }
    }

    fn decide(&mut self, name: &[u8], argv: &[Vec<u8>], complete: bool) -> Decision {
        // The server finds a command by comparing C strings, so it can take
        // `AUTH\0x` for AUTH. No command has such a name.
        if !name.iter().all(u8::is_ascii_graphic) {
            return Decision::Refuse(BINARY_NAME);
        }
        match name {
            b"AUTH" => self.auth(argv, complete),
            b"HELLO" => self.hello(argv, complete),
            // Drops the connection to the default user, which on a stock
            // server is unrestricted.
            b"RESET" => Decision::Refuse("RESET would drop this connection's authentication"),
            // Makes the server connect elsewhere, with credentials as
            // arguments.
            b"MIGRATE" => Decision::Refuse("MIGRATE is not relayed"),
            b"SENTINEL" => Decision::Refuse("Sentinel is not relayed: this endpoint is one server"),
            b"CLIENT" => self.client(argv, complete),
            b"CLUSTER" => Self::cluster(argv, complete),
            _ => Decision::Forward,
        }
    }
}
