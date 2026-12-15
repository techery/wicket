#![no_main]
//! Host rules (`example.com`, `*.example.com:8443`) and canonical host names.
//! A profile writes the rules; the sandboxed command names the host.
use libfuzzer_sys::{
    arbitrary::{Result, Unstructured},
    fuzz_target,
};
use std::net::IpAddr;
use wicket_net::{HostRule, canonical_host, hostname, permitted};

// A host name in its one spelling: lowercase, at least two labels, no
// trailing dot, and no spelling of an address. Spelling it again changes
// nothing.
fn canonical(host: &str) {
    let Some(name) = canonical_host(host) else {
        return;
    };
    assert!(hostname(&name) && name.contains('.'));
    assert_eq!(name, name.to_ascii_lowercase());
    assert!(name.parse::<IpAddr>().is_err());
    assert_eq!(canonical_host(&name).as_deref(), Some(name.as_str()));
    assert!(host.eq_ignore_ascii_case(&name) || host.eq_ignore_ascii_case(&format!("{name}.")));
}

// The host part of an entry that parsed, and whether it covers subdomains.
fn named(entry: &str) -> (bool, &str) {
    let name = entry.rsplit_once(':').map_or(entry, |(name, _)| name);
    match name.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, name),
    }
}

fn run(data: &[u8]) -> Result<()> {
    let mut u = Unstructured::new(data);
    let (outer, inner, host): (&str, &str, &str) = (u.arbitrary()?, u.arbitrary()?, u.arbitrary()?);
    let (port, default_port) = (u.arbitrary::<u16>()?, u.arbitrary::<u16>()?);
    canonical(host);
    let rules: Vec<(HostRule, &str)> = [outer, inner]
        .into_iter()
        .filter_map(|entry| Some((HostRule::parse(entry)?, entry)))
        .collect();
    for (rule, entry) in &rules {
        let (subdomains, name) = named(entry);
        assert_eq!(canonical_host(name).as_deref(), Some(name));
        assert!(rule.covers(rule, default_port));
        if rule.matches(host, port, default_port) {
            // A rule names its host, or names a host under it, and no other.
            match subdomains {
                false => assert_eq!(host, name),
                true => assert!(host.len() > name.len() + 1 && host.ends_with(&format!(".{name}"))),
            }
        }
    }
    let matching = rules
        .iter()
        .any(|(rule, _)| rule.matches(host, port, default_port));
    let only: Vec<HostRule> = rules.iter().map(|(rule, _)| rule.clone()).collect();
    assert_eq!(permitted(&only, host, port, default_port), matching);
    if let [(outer, _), (inner, _)] = rules.as_slice() {
        // One rule covers another only if it names every host the other does.
        if outer.covers(inner, default_port) && inner.matches(host, port, default_port) {
            assert!(outer.matches(host, port, default_port));
        }
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = run(data);
});
