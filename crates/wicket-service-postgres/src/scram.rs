//! SCRAM-SHA-256 (RFC 5802, RFC 7677) as PostgreSQL speaks it.
//!
//! The client half signs in to the real server. It proves knowledge of the
//! password without sending it, and it makes the server prove the same: a
//! server that cannot produce the right signature is not the one the
//! password belongs to, whatever it says next.
//!
//! No channel binding: the service always sends the `n` flag, which a server
//! accepts with or without TLS.
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use ring::{
    digest, hmac, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use std::num::NonZeroU32;

pub(crate) const MECHANISM: &str = "SCRAM-SHA-256";

/// The most key-derivation rounds a server may ask for. The count comes from
/// a server that has not proven anything yet, and each round costs time here.
/// PostgreSQL's default is 4096.
pub(crate) const MAX_ITERATIONS: u32 = 100_000;

/// "The client does not support channel binding", and no authorization name.
const GS2_HEADER: &str = "n,,";

type Hash = [u8; 32];

fn mac(key: &[u8], data: &[u8]) -> Hash {
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key), data);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

fn sha256(data: &[u8]) -> Hash {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());
    out
}

struct Keys {
    client: Hash,
    stored: Hash,
    server: Hash,
}

/// `password` is used as its bytes. For printable ASCII that is what the
/// SASLprep step of the standard yields too.
fn keys(password: &[u8], salt: &[u8], iterations: NonZeroU32) -> Keys {
    let mut salted = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        iterations,
        salt,
        password,
        &mut salted,
    );
    let client = mac(&salted, b"Client Key");
    Keys {
        client,
        stored: sha256(&client),
        server: mac(&salted, b"Server Key"),
    }
}

/// Why the server's first message was not answered.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Rejected {
    Malformed,
    /// The server's nonce does not extend the client's.
    Nonce,
    /// The number of rounds asked for: none, or more than the cap.
    Iterations(u32),
}

/// The client half of one exchange.
pub(crate) struct Client {
    nonce: String,
    first_bare: String,
}

impl Client {
    /// `None` when the system has no randomness to give.
    pub(crate) fn new() -> Option<Self> {
        let mut seed = [0u8; 18];
        SystemRandom::new().fill(&mut seed).ok()?;
        // PostgreSQL takes the role from the startup packet and ignores the
        // name here, so none is sent.
        Some(Self::with("", &BASE64.encode(seed)))
    }

    fn with(user: &str, nonce: &str) -> Self {
        Self {
            nonce: nonce.to_owned(),
            first_bare: format!("n={user},r={nonce}"),
        }
    }

    /// The client-first message.
    pub(crate) fn first(&self) -> String {
        format!("{GS2_HEADER}{}", self.first_bare)
    }

    /// The client-final message for the server's first, and what the server
    /// must answer to it.
    pub(crate) fn respond(
        &self,
        password: &[u8],
        server_first: &str,
    ) -> Result<(String, Expected), Rejected> {
        // In this order, with nothing before them: a leading `m=` is an
        // extension the client must not ignore.
        let mut attributes = server_first.split(',');
        let mut attribute = |name: &str| {
            attributes
                .next()
                .and_then(|attribute| attribute.strip_prefix(name))
                .ok_or(Rejected::Malformed)
        };
        let (nonce, salt, count) = (attribute("r=")?, attribute("s=")?, attribute("i=")?);
        if nonce.len() <= self.nonce.len() || !nonce.starts_with(&self.nonce) {
            return Err(Rejected::Nonce);
        }
        let salt = BASE64.decode(salt).map_err(|_| Rejected::Malformed)?;
        if salt.is_empty() || count.is_empty() || !count.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Rejected::Malformed);
        }
        let count = count.parse::<u32>().unwrap_or(u32::MAX);
        let iterations = NonZeroU32::new(count)
            .filter(|_| count <= MAX_ITERATIONS)
            .ok_or(Rejected::Iterations(count))?;

        let keys = keys(password, &salt, iterations);
        let without_proof = format!("c={},r={nonce}", BASE64.encode(GS2_HEADER));
        let auth_message = format!("{},{server_first},{without_proof}", self.first_bare);
        let mut proof = keys.client;
        for (byte, mask) in proof
            .iter_mut()
            .zip(mac(&keys.stored, auth_message.as_bytes()))
        {
            *byte ^= mask;
        }
        Ok((
            format!("{without_proof},p={}", BASE64.encode(proof)),
            Expected {
                server_key: keys.server,
                auth_message,
            },
        ))
    }
}

/// The signature only a server that knows the password's verifier can give.
pub(crate) struct Expected {
    server_key: Hash,
    auth_message: String,
}

impl Expected {
    /// Whether the server-final message carries that signature. The
    /// comparison takes the same time wherever the two differ.
    pub(crate) fn matches(&self, server_final: &str) -> bool {
        let signature = server_final
            .split(',')
            .next()
            .and_then(|attribute| attribute.strip_prefix("v="))
            .and_then(|value| BASE64.decode(value).ok());
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.server_key);
        signature.is_some_and(|signature| {
            hmac::verify(&key, self.auth_message.as_bytes(), &signature).is_ok()
        })
    }
}

/// The server half, checked against the same vectors as the client half. A
/// service on a loopback port uses it to make its client show the run's
/// password, and the in-process tests use it to play the real server.
pub(crate) struct Server {
    keys: Keys,
    salt: Vec<u8>,
    iterations: u32,
    nonce: String,
    /// The messages so far, once the client has spoken:
    /// (gs2 header, client-first-bare, server-first).
    heard: Option<(String, String, String)>,
}

/// Rounds for the password of a loopback port: a random value made for one
/// run, which needs no stretching.
const LOCAL_ITERATIONS: u32 = 4096;

impl Server {
    /// A server for one exchange over `password`, with a salt and a nonce
    /// of its own. `None` when the system has no randomness to give.
    pub(crate) fn fresh(password: &[u8]) -> Option<Self> {
        let mut seed = [0u8; 34];
        SystemRandom::new().fill(&mut seed).ok()?;
        let (salt, nonce) = seed.split_at(16);
        Some(Self::new(
            password,
            salt,
            LOCAL_ITERATIONS,
            &BASE64.encode(nonce),
        ))
    }

    /// `nonce` is the server's own part of the nonce.
    pub(crate) fn new(password: &[u8], salt: &[u8], iterations: u32, nonce: &str) -> Self {
        Self {
            keys: keys(password, salt, NonZeroU32::new(iterations).unwrap()),
            salt: salt.to_vec(),
            iterations,
            nonce: nonce.to_owned(),
            heard: None,
        }
    }

    /// The server-first message for a client-first. Without TLS there is no
    /// channel to bind, so a client asking for a binding is refused.
    pub(crate) fn first(&mut self, client_first: &str) -> Option<String> {
        let mut parts = client_first.splitn(3, ',');
        let (flag, authzid, bare) = (parts.next()?, parts.next()?, parts.next()?);
        if !matches!(flag, "n" | "y") || !authzid.is_empty() {
            return None;
        }
        let nonce = bare
            .split(',')
            .find_map(|attribute| attribute.strip_prefix("r="))
            .filter(|nonce| !nonce.is_empty())?;
        let server_first = format!(
            "r={nonce}{},s={},i={}",
            self.nonce,
            BASE64.encode(&self.salt),
            self.iterations
        );
        self.heard = Some((
            format!("{flag},{authzid},"),
            bare.to_owned(),
            server_first.clone(),
        ));
        Some(server_first)
    }

    /// The server-final message, when the client's proof shows that it knows
    /// the password: the proof undoes to a key whose hash is the stored key.
    pub(crate) fn finish(&self, client_final: &str) -> Option<String> {
        let (gs2, bare, server_first) = self.heard.as_ref()?;
        let (without_proof, proof) = client_final.rsplit_once(",p=")?;
        let mut attributes = without_proof.split(',');
        let binding = attributes.next()?.strip_prefix("c=")?;
        let nonce = attributes.next()?.strip_prefix("r=")?;
        let expected_nonce = server_first.split(',').next()?.strip_prefix("r=")?;
        if BASE64.decode(binding).ok()? != gs2.as_bytes() || nonce != expected_nonce {
            return None;
        }
        let proof = BASE64.decode(proof).ok()?;
        if proof.len() != 32 {
            return None;
        }
        let auth_message = format!("{bare},{server_first},{without_proof}");
        let mut candidate = mac(&self.keys.stored, auth_message.as_bytes());
        for (byte, mask) in candidate.iter_mut().zip(proof) {
            *byte ^= mask;
        }
        wicket_service::same_secret(&sha256(&candidate), &self.keys.stored).then(|| {
            let signature = mac(&self.keys.server, auth_message.as_bytes());
            format!("v={}", BASE64.encode(signature))
        })
    }
}

// Reached from `crate::fuzzing`; a fixed nonce needs the private `Client::with`.
#[cfg(feature = "fuzzing")]
pub(crate) mod fuzzing {
    use super::*;

    /// The client half of one exchange, with a nonce of the caller's choosing.
    pub struct ScramClient(Client);

    impl ScramClient {
        /// A client that sends `nonce` and no user name, as the service does.
        pub fn new(nonce: &str) -> Self {
            Self(Client::with("", nonce))
        }

        /// The client-first message.
        pub fn first(&self) -> String {
            self.0.first()
        }

        /// The client-final message and the signature to expect, or why the server-first was refused.
        pub fn respond(
            &self,
            password: &[u8],
            server_first: &str,
        ) -> Result<(String, ScramExpected), String> {
            match self.0.respond(password, server_first) {
                Ok((reply, expected)) => Ok((reply, ScramExpected(expected))),
                Err(rejected) => Err(format!("{rejected:?}")),
            }
        }
    }

    /// The signature only a server that knows the password can give.
    pub struct ScramExpected(Expected);

    impl ScramExpected {
        /// Whether the server-final message carries that signature.
        pub fn matches(&self, server_final: &str) -> bool {
            self.0.matches(server_final)
        }
    }

    /// The server half of one exchange.
    pub struct ScramServer(Server);

    impl ScramServer {
        /// `iterations` is not zero, as with every caller of `Server::new`.
        pub fn new(password: &[u8], salt: &[u8], iterations: u32, nonce: &str) -> Self {
            Self(Server::new(password, salt, iterations, nonce))
        }

        /// The server-first message for a client-first.
        pub fn first(&mut self, client_first: &str) -> Option<String> {
            self.0.first(client_first)
        }

        /// The server-final message, when the client's proof holds.
        pub fn finish(&self, client_final: &str) -> Option<String> {
            self.0.finish(client_final)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Vector {
        password: &'static [u8],
        user: &'static str,
        client_nonce: &'static str,
        server_nonce: &'static str,
        salt: &'static str,
        proof: &'static str,
        signature: &'static str,
    }

    // RFC 7677, section 3.
    const RFC_7677: Vector = Vector {
        password: b"pencil",
        user: "user",
        client_nonce: "rOprNGfwEbeRWgbNEkqO",
        server_nonce: "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
        salt: "W22ZaJ0SNY7soEsUEjb6gQ==",
        proof: "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
        signature: "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
    };

    // psql 18.1 signing in to PostgreSQL 18.1, with the empty user name
    // libpq sends.
    const PSQL_18: Vector = Vector {
        password: b"pencil",
        user: "",
        client_nonce: "3DkPxMuPSpI6mX+n3n+nfLxR",
        server_nonce: "L0X7ndiKq3rPIlYviDGT1wDa",
        salt: "wnjYo450DDO/CSkMwXMhhQ==",
        proof: "ttmmUbnNnAEj02USTiALTMNbthEUeHAYXxAaVSjhUVk=",
        signature: "LDa7dje7dZChspCAWbmLjqBhrKxq6vUUh3D2NxEXBMw=",
    };

    impl Vector {
        fn server_first(&self) -> String {
            format!(
                "r={}{},s={},i=4096",
                self.client_nonce, self.server_nonce, self.salt
            )
        }

        fn client_final(&self) -> String {
            format!(
                "c=biws,r={}{},p={}",
                self.client_nonce, self.server_nonce, self.proof
            )
        }

        fn server_final(&self) -> String {
            format!("v={}", self.signature)
        }
    }

    #[test]
    fn the_client_half_reproduces_the_published_and_the_captured_exchange() {
        for vector in [RFC_7677, PSQL_18] {
            let client = Client::with(vector.user, vector.client_nonce);
            assert_eq!(
                client.first(),
                format!("n,,n={},r={}", vector.user, vector.client_nonce)
            );
            let (reply, expected) = client
                .respond(vector.password, &vector.server_first())
                .unwrap();
            assert_eq!(reply, vector.client_final());
            assert!(expected.matches(&vector.server_final()));
            // Extensions may follow the signature.
            assert!(expected.matches(&format!("{},x=later", vector.server_final())));

            // Any other signature, an error, or no signature is not proof.
            let mut flipped = BASE64.decode(vector.signature).unwrap();
            flipped[31] ^= 1;
            for forged in [
                format!("v={}", BASE64.encode(&flipped)),
                format!("v={}", BASE64.encode(&flipped[..31])),
                format!("v={}", BASE64.encode([0u8; 32])),
                "v=".to_owned(),
                "v=not base64".to_owned(),
                "e=invalid-proof".to_owned(),
                String::new(),
                vector.signature.to_owned(),
            ] {
                assert!(!expected.matches(&forged), "{forged}");
            }
            // A different password answers differently and expects another
            // signature.
            let (other, expected) = client.respond(b"pencils", &vector.server_first()).unwrap();
            assert_ne!(other, reply);
            assert!(!expected.matches(&vector.server_final()));
        }
    }

    #[test]
    fn the_server_half_reproduces_them_too() {
        for vector in [RFC_7677, PSQL_18] {
            let salt = BASE64.decode(vector.salt).unwrap();
            let mut server = Server::new(vector.password, &salt, 4096, vector.server_nonce);
            let client_first = format!("n,,n={},r={}", vector.user, vector.client_nonce);
            assert_eq!(server.first(&client_first).unwrap(), vector.server_first());
            assert_eq!(
                server.finish(&vector.client_final()).unwrap(),
                vector.server_final()
            );

            // A proof made with another password, a changed nonce and a
            // changed channel-binding field are all refused.
            let client = Client::with(vector.user, vector.client_nonce);
            let (wrong, _) = client.respond(b"pencils", &vector.server_first()).unwrap();
            assert_eq!(server.finish(&wrong), None);
            let genuine = vector.client_final();
            assert_eq!(server.finish(&genuine.replace("c=biws", "c=eSws")), None);
            assert_eq!(server.finish(&genuine.replace(",r=", ",r=x")), None);
            assert_eq!(server.finish("c=biws,r=,p="), None);
        }
        // A client that asks for channel binding has no channel to bind.
        let mut server = Server::new(b"pencil", b"salt", 4096, "abc");
        assert_eq!(server.first("p=tls-server-end-point,,n=,r=xyz"), None);
        assert_eq!(server.first("n,,n=,r="), None);
        assert_eq!(server.finish("c=biws,r=xyzabc,p=AAAA"), None);
    }

    #[test]
    fn the_keys_are_the_verifier_the_real_server_stores() {
        // pg_authid.rolpassword for the captured role:
        // SCRAM-SHA-256$4096:<salt>$<StoredKey>:<ServerKey>
        let salt = BASE64.decode(PSQL_18.salt).unwrap();
        let keys = keys(b"pencil", &salt, NonZeroU32::new(4096).unwrap());
        assert_eq!(
            BASE64.encode(keys.stored),
            "b4hnPYkOKNxvQ9NWyqs1zsMwQM9vH7rYfhAPiSkScKU="
        );
        assert_eq!(
            BASE64.encode(keys.server),
            "nXfHQhqtmHodBzUJ8NXiPuv8xy1sx0KmkoAxsh4Av24="
        );
    }

    #[test]
    fn a_server_first_message_must_be_well_formed_and_extend_the_nonce() {
        let client = Client::with("", "abc");
        let respond = |server_first: &str| client.respond(b"pencil", server_first).map(|_| ());
        assert_eq!(respond("r=abcX,s=AAAA,i=4096"), Ok(()));
        assert_eq!(respond("r=abcX,s=AAAA,i=4096,x=extension"), Ok(()));
        for (server_first, expected) in [
            // The server's nonce must add to the client's.
            ("r=abc,s=AAAA,i=4096", Rejected::Nonce),
            ("r=abX,s=AAAA,i=4096", Rejected::Nonce),
            ("r=Xabc,s=AAAA,i=4096", Rejected::Nonce),
            ("r=,s=AAAA,i=4096", Rejected::Nonce),
            ("", Rejected::Malformed),
            ("r=abcX", Rejected::Malformed),
            ("r=abcX,s=AAAA", Rejected::Malformed),
            ("s=AAAA,r=abcX,i=4096", Rejected::Malformed),
            ("m=ext,r=abcX,s=AAAA,i=4096", Rejected::Malformed),
            ("e=other-error", Rejected::Malformed),
            ("r=abcX,s=,i=4096", Rejected::Malformed),
            ("r=abcX,s=not base64,i=4096", Rejected::Malformed),
            ("r=abcX,s=AAAA,i=", Rejected::Malformed),
            ("r=abcX,s=AAAA,i=+4096", Rejected::Malformed),
            ("r=abcX,s=AAAA,i=4096x", Rejected::Malformed),
            ("r=abcX,s=AAAA,i=-1", Rejected::Malformed),
        ] {
            assert_eq!(respond(server_first), Err(expected), "{server_first}");
        }
    }

    #[test]
    fn the_iteration_count_is_capped_before_any_work_is_done() {
        let client = Client::with("", "abc");
        let respond = |count: &str| {
            client
                .respond(b"pencil", &format!("r=abcX,s=AAAA,i={count}"))
                .map(|_| ())
        };
        assert_eq!(respond("1"), Ok(()));
        assert_eq!(respond(&MAX_ITERATIONS.to_string()), Ok(()));
        assert_eq!(respond("0"), Err(Rejected::Iterations(0)));
        assert_eq!(
            respond(&(MAX_ITERATIONS + 1).to_string()),
            Err(Rejected::Iterations(MAX_ITERATIONS + 1))
        );
        // Counts that would take minutes, or do not fit a number at all,
        // are refused at once.
        let started = std::time::Instant::now();
        assert_eq!(respond("4294967295"), Err(Rejected::Iterations(u32::MAX)));
        assert_eq!(
            respond("99999999999999999999"),
            Err(Rejected::Iterations(u32::MAX))
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn each_exchange_has_a_fresh_printable_nonce() {
        let (one, two) = (Client::new().unwrap(), Client::new().unwrap());
        assert_ne!(one.nonce, two.nonce);
        assert_eq!(one.nonce.len(), 24);
        assert!(one.nonce.bytes().all(|b| b.is_ascii_graphic() && b != b','));
        assert_eq!(one.first(), format!("n,,n=,r={}", one.nonce));
    }
}
