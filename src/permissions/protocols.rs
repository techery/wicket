//! The service kinds this build knows. Optional kinds are separate crates
//! selected by cargo features.
use anyhow::{Result, bail};
use std::sync::Arc;
use wicket_service::{Protocol, Tcp};

// The placeholder crate names its kind in a build that carries it.
#[cfg(feature = "mongo")]
const MONGO: &str = wicket_service_mongo::KIND;
#[cfg(not(feature = "mongo"))]
const MONGO: &str = "mongodb";

// (kind in a profile, cargo feature, whether this build includes it)
const OPTIONAL: [(&str, &str, bool); 3] = [
    ("postgres", "postgres", cfg!(feature = "postgres")),
    ("redis", "redis", cfg!(feature = "redis")),
    (MONGO, "mongo", cfg!(feature = "mongo")),
];

pub fn find(kind: &str) -> Result<Arc<dyn Protocol>> {
    if kind == Tcp.kind() {
        return Ok(Arc::new(Tcp));
    }
    #[cfg(feature = "postgres")]
    if kind == wicket_service_postgres::KIND {
        return Ok(Arc::new(wicket_service_postgres::Postgres));
    }
    #[cfg(feature = "redis")]
    if kind == wicket_service_redis::KIND {
        return Ok(Arc::new(wicket_service_redis::Redis));
    }
    match OPTIONAL.iter().find(|(known, ..)| *known == kind) {
        Some((_, feature, false)) => bail!(
            "this build does not include the {kind} service; rebuild with --features {feature}"
        ),
        Some(_) => bail!("the {kind} service is not implemented yet; use kind = \"tcp\""),
        None => bail!("unknown service kind {kind:?}; expected tcp, postgres, redis or mongodb"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_relays_are_always_built_and_optional_kinds_follow_their_features() {
        assert_eq!(find("tcp").unwrap().kind(), "tcp");
        let error = |kind| format!("{:#}", find(kind).err().unwrap());
        assert!(error("mysql").contains("unknown service kind"));
        for (kind, feature, built) in OPTIONAL {
            match find(kind) {
                Ok(protocol) => assert!(built && protocol.kind() == kind),
                Err(error) if built => {
                    assert!(
                        format!("{error:#}").contains("not implemented yet"),
                        "{error:#}"
                    )
                }
                Err(error) => assert!(
                    format!("{error:#}").contains(&format!("--features {feature}")),
                    "{error:#}"
                ),
            }
        }
        // Whichever way it is built, the kind has one name.
        assert_eq!(MONGO, "mongodb");
    }

    // The fixture asks the test binary which optional kinds it carries.
    #[cfg(feature = "redis")]
    #[test]
    fn this_build_has_redis() {
        assert_eq!(find("redis").unwrap().kind(), wicket_service_redis::KIND);
    }
}
