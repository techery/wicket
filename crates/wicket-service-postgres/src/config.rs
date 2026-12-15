//! A service's settings in a profile, and what the command is told about
//! the local endpoint.
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{ffi::OsString, path::Path};
use wicket_service::{Endpoint, Listen, Target, Tls, Transport};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Settings {
    /// The role the service signs in as.
    pub(crate) user: String,
    /// The variable outside the sandbox that holds the role's password.
    pub(crate) password_env: String,
    /// The databases a client may open. Any, when absent.
    pub(crate) databases: Option<Vec<String>>,
    #[serde(default)]
    pub(crate) tls: Tls,
    /// The name the server's certificate must carry. The target's host,
    /// when absent.
    pub(crate) server_name: Option<String>,
    /// Whether the command also receives the standard client variables.
    #[serde(default)]
    pub(crate) client_env: bool,
    /// A socket, or a loopback port for clients that cannot use one.
    #[serde(default)]
    pub(crate) listen: Listen,
}

/// A name the server takes as it is: not empty, no zero byte, and short
/// enough to fit a startup packet many times over.
fn name(value: &str) -> bool {
    !value.is_empty() && value.len() <= 255 && !value.contains('\0')
}

fn variable(value: &str) -> bool {
    value
        .bytes()
        .enumerate()
        .all(|(at, b)| b == b'_' || b.is_ascii_alphabetic() || (at > 0 && b.is_ascii_digit()))
        && !value.is_empty()
}

impl Settings {
    /// Checks the forms only: no secret is read, nothing is resolved.
    pub(crate) fn parse(target: &Target, table: &toml::Table) -> Result<Self> {
        let settings: Self = table
            .clone()
            .try_into()
            .with_context(|| format!("service {}: invalid postgres settings", target.name))?;
        settings
            .check(target)
            .with_context(|| format!("service {}", target.name))?;
        Ok(settings)
    }

    fn check(&self, target: &Target) -> Result<()> {
        ensure!(
            name(&self.user),
            "user names the role to sign in as, not {:?}",
            self.user
        );
        ensure!(
            variable(&self.password_env),
            "password_env names an environment variable, not {:?}",
            self.password_env
        );
        if let Some(databases) = &self.databases {
            ensure!(
                !databases.is_empty(),
                "databases lists at least one database; leave it out to allow any"
            );
            for database in databases {
                ensure!(name(database), "invalid database name {database:?}");
            }
        }
        self.transport(target).map(drop)
    }

    /// Where the server is and how the launcher makes sure of it.
    pub(crate) fn transport(&self, target: &Target) -> Result<Transport> {
        Transport::new(target, self.tls, self.server_name.as_deref())
    }

    /// The database a client gets when it names none of its own: the first
    /// one listed.
    fn default_database(&self) -> Option<&str> {
        self.databases.as_ref()?.first().map(String::as_str)
    }

    /// Variables that point a client at the endpoint. For the socket they
    /// carry the role and the place, and no password: the socket asks for
    /// none. For a port they also carry the password the port asks for,
    /// which is made for the run and is nothing to the real server.
    pub(crate) fn environment(
        &self,
        target: &Target,
        endpoint: &Endpoint<'_>,
    ) -> Vec<(String, OsString)> {
        let user = escaped(&self.user, "");
        let database = escaped(self.default_database().unwrap_or_default(), "");
        let service = target.name.to_ascii_uppercase();
        let mut variables = Vec::new();
        let (host, port, password, url): (OsString, String, Option<&str>, String) = match endpoint {
            Endpoint::Socket(socket) => {
                // Clients find the socket as `.s.PGSQL.<port>` inside a
                // directory.
                let directory = socket.parent().unwrap_or(Path::new("/"));
                let port = target.port.to_string();
                // The host in the authority is a placeholder for URL
                // parsers that insist on one. Every client takes the `host`
                // parameter over it.
                let url = format!(
                    "postgresql://{user}@localhost/{database}?host={}&port={port}&sslmode=disable",
                    escaped(&directory.to_string_lossy(), "/"),
                );
                (directory.into(), port, None, url)
            }
            Endpoint::Port { port, secret } => {
                // The form a JDBC driver takes, which cannot use a socket.
                variables.push((
                    format!("WICKET_SERVICE_{service}_JDBC_URL"),
                    format!(
                        "jdbc:postgresql://127.0.0.1:{port}/{database}?user={user}&password={secret}&sslmode=disable"
                    )
                    .into(),
                ));
                let url = format!(
                    "postgresql://{user}:{secret}@127.0.0.1:{port}/{database}?sslmode=disable"
                );
                ("127.0.0.1".into(), port.to_string(), Some(*secret), url)
            }
        };
        variables.insert(
            0,
            (format!("WICKET_SERVICE_{service}_URL"), url.clone().into()),
        );
        if self.client_env {
            variables.push(("PGHOST".into(), host));
            variables.push(("PGPORT".into(), port.into()));
            variables.push(("PGUSER".into(), (&self.user).into()));
            if let Some(database) = self.default_database() {
                variables.push(("PGDATABASE".into(), database.into()));
            }
            if let Some(password) = password {
                variables.push(("PGPASSWORD".into(), password.into()));
            }
            // The endpoint is local and offers no TLS. A client told to
            // require it would refuse to connect.
            variables.push(("PGSSLMODE".into(), "disable".into()));
            variables.push(("DATABASE_URL".into(), url.into()));
        }
        variables
    }
}

/// Percent-encoding for one URL component. `plain` lists further characters
/// the component may hold as they are.
fn escaped(text: &str, plain: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric()
            || b"-._~".contains(&byte)
            || plain.as_bytes().contains(&byte)
        {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(host: &str) -> Target {
        Target {
            name: "db".into(),
            host: host.into(),
            port: 5432,
        }
    }

    fn parse(text: &str) -> Result<Settings> {
        Settings::parse(&target("db.corp.test"), &toml::from_str(text).unwrap())
    }

    fn refusal(text: &str) -> String {
        format!("{:#}", parse(text).unwrap_err())
    }

    const MINIMAL: &str = "user = \"app\"\npassword_env = \"APP_DB_PASSWORD\"\n";

    #[test]
    fn the_role_and_its_password_variable_are_required_and_the_rest_has_defaults() {
        let settings = parse(MINIMAL).unwrap();
        assert_eq!(settings.user, "app");
        assert_eq!(settings.password_env, "APP_DB_PASSWORD");
        assert_eq!(settings.databases, None);
        assert_eq!(settings.tls, Tls::VerifyFull);
        assert_eq!(settings.server_name, None);
        assert!(!settings.client_env);

        let full = parse(&format!(
            "{MINIMAL}databases = [\"appdb\", \"reports\"]\ntls = \"verify-full\"\n\
             server_name = \"db.internal.example\"\nclient_env = true\n"
        ))
        .unwrap();
        assert_eq!(
            full.databases.as_deref(),
            Some(&["appdb".to_owned(), "reports".to_owned()][..])
        );
        assert!(full.client_env);
        assert_eq!(
            parse(&format!("{MINIMAL}tls = \"disable\"\n")).unwrap().tls,
            Tls::Disable
        );

        assert!(refusal("password_env = \"P\"").contains("missing field `user`"));
        assert!(refusal("user = \"app\"").contains("missing field `password_env`"));
        assert!(refusal("").contains("service db"));
    }

    #[test]
    fn unknown_keys_and_malformed_values_are_refused() {
        for (extra, expected) in [
            ("password = \"hunter2\"", "unknown field `password`"),
            ("sslmode = \"require\"", "unknown field `sslmode`"),
            ("tls = \"require\"", "unknown variant `require`"),
            ("tls = \"prefer\"", "unknown variant `prefer`"),
            ("tls = true", "invalid type"),
            ("databases = \"appdb\"", "invalid type"),
            ("databases = []", "at least one database"),
            ("databases = [\"\"]", "invalid database name"),
            ("databases = [\"a\\u0000b\"]", "invalid database name"),
            ("client_env = \"yes\"", "invalid type"),
            ("server_name = \"not a host\"", "not a host name"),
            ("server_name = \"\"", "not a host name"),
        ] {
            let message = refusal(&format!("{MINIMAL}{extra}\n"));
            assert!(message.contains(expected), "{extra}: {message}");
            assert!(message.contains("service db"), "{message}");
        }
        for (settings, expected) in [
            ("user = \"\"\npassword_env = \"P\"", "user names the role"),
            (
                "user = \"a\\u0000b\"\npassword_env = \"P\"",
                "user names the role",
            ),
            (
                "user = \"app\"\npassword_env = \"\"",
                "names an environment variable",
            ),
            (
                "user = \"app\"\npassword_env = \"1PASSWORD\"",
                "names an environment variable",
            ),
            (
                "user = \"app\"\npassword_env = \"hunter2!\"",
                "names an environment variable",
            ),
            (
                "user = \"app\"\npassword_env = \"A B\"",
                "names an environment variable",
            ),
        ] {
            let message = refusal(settings);
            assert!(message.contains(expected), "{settings}: {message}");
        }
        // A name for a certificate nobody will look at is a mistake.
        let message = refusal(&format!(
            "{MINIMAL}tls = \"disable\"\nserver_name = \"db.corp.test\"\n"
        ));
        assert!(message.contains("server_name has no effect"), "{message}");
    }

    #[test]
    fn the_certificate_name_is_the_setting_or_else_the_target_host() {
        let settings = parse(MINIMAL).unwrap();
        assert!(
            settings
                .transport(&target("db.corp.test"))
                .unwrap()
                .verifies()
        );
        // An address is matched against the certificate's IP names.
        assert!(settings.transport(&target("10.0.0.7")).unwrap().verifies());
        let named = parse(&format!("{MINIMAL}server_name = \"db.internal.example\"\n")).unwrap();
        assert!(named.transport(&target("10.0.0.7")).unwrap().verifies());

        // Without TLS the host need not be a name a certificate could carry.
        let table: toml::Table = toml::from_str(MINIMAL).unwrap();
        assert!(Settings::parse(&target("not a host"), &table).is_err());
        let plain: toml::Table = toml::from_str(&format!("{MINIMAL}tls = \"disable\"\n")).unwrap();
        let plain = Settings::parse(&target("not a host"), &plain).unwrap();
        assert!(!plain.transport(&target("not a host")).unwrap().verifies());
    }

    fn exported(text: &str) -> Vec<(String, String)> {
        let socket = Path::new("/private/tmp/wicket-net-Ab12/db/.s.PGSQL.5432");
        parse(text)
            .unwrap()
            .environment(&target("db.corp.test"), &Endpoint::Socket(socket))
            .into_iter()
            .map(|(name, value)| (name, value.into_string().unwrap()))
            .collect()
    }

    #[test]
    fn the_command_always_gets_a_url_and_the_client_variables_on_request() {
        let pairs = |list: &[(&str, &str)]| -> Vec<(String, String)> {
            list.iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect()
        };
        let directory = "/private/tmp/wicket-net-Ab12/db";
        let any = format!("postgresql://app@localhost/?host={directory}&port=5432&sslmode=disable");
        assert_eq!(exported(MINIMAL), pairs(&[("WICKET_SERVICE_DB_URL", &any)]));

        let url =
            format!("postgresql://app@localhost/appdb?host={directory}&port=5432&sslmode=disable");
        assert_eq!(
            exported(&format!(
                "{MINIMAL}databases = [\"appdb\", \"reports\"]\nclient_env = true\n"
            )),
            pairs(&[
                ("WICKET_SERVICE_DB_URL", &url),
                ("PGHOST", directory),
                ("PGPORT", "5432"),
                ("PGUSER", "app"),
                ("PGDATABASE", "appdb"),
                ("PGSSLMODE", "disable"),
                ("DATABASE_URL", &url),
            ])
        );

        // Without a list there is no database to name: the client's own
        // default applies.
        let names: Vec<String> = exported(&format!("{MINIMAL}client_env = true\n"))
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            names,
            [
                "WICKET_SERVICE_DB_URL",
                "PGHOST",
                "PGPORT",
                "PGUSER",
                "PGSSLMODE",
                "DATABASE_URL"
            ]
        );
    }

    #[test]
    fn names_are_escaped_in_the_url_and_no_variable_holds_a_credential() {
        let exported = exported(
            "user = \"build bot@corp\"\npassword_env = \"APP_DB_PASSWORD\"\n\
             databases = [\"app/db?x=1&y#z\"]\nclient_env = true\n",
        );
        let url = &exported[0].1;
        assert_eq!(
            url,
            "postgresql://build%20bot%40corp@localhost/app%2Fdb%3Fx%3D1%26y%23z\
             ?host=/private/tmp/wicket-net-Ab12/db&port=5432&sslmode=disable"
        );
        for (name, value) in &exported {
            assert!(!name.contains("PASSWORD"), "{name}");
            assert!(!value.contains("APP_DB_PASSWORD"), "{name}={value}");
        }
        assert_eq!(escaped("a b/c~d", "/"), "a%20b/c~d");
        assert_eq!(escaped("é", ""), "%C3%A9");
    }
}
