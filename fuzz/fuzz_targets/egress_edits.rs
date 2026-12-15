#![no_main]
//! Header edits: headers a profile sets, removes or strips for one host, and
//! the requests and answers they are applied to. A profile that passes its
//! check always builds, and does to the headers what it says.
use libfuzzer_sys::{
    arbitrary::{Result, Unstructured},
    fuzz_target,
};
use std::collections::{BTreeMap, BTreeSet};
use wicket_egress::{
    HeaderEdits,
    fuzzing::{HeaderMap, HeaderName, HeaderValue, edit_headers},
};
use wicket_net::HostRule;

const NAMES: [&str; 6] = [
    "Authorization",
    "x-team",
    "cookie",
    "Set-Cookie",
    "host",
    "X-A",
];
const CREDENTIALS: [&str; 3] = ["API_TOKEN", "OTHER", "x"];

fn name(u: &mut Unstructured<'_>) -> Result<String> {
    Ok(match u.arbitrary()? {
        true => NAMES[u.choose_index(NAMES.len())?].to_owned(),
        false => u.arbitrary()?,
    })
}

// A value that may name credentials as `{NAME}` among other text.
fn value(u: &mut Unstructured<'_>) -> Result<String> {
    let mut out = String::new();
    for _ in 0..u.int_in_range(0..=3)? {
        out.push_str(u.arbitrary()?);
        if u.arbitrary()? {
            out.push('{');
            out.push_str(CREDENTIALS[u.choose_index(CREDENTIALS.len())?]);
            out.push('}');
        }
    }
    Ok(out)
}

fn headers(u: &mut Unstructured<'_>) -> Result<HeaderMap> {
    let mut map = HeaderMap::new();
    for _ in 0..u.int_in_range(0..=4)? {
        let name = HeaderName::from_bytes(name(u)?.as_bytes());
        let value = HeaderValue::from_bytes(u.arbitrary()?);
        if let (Ok(name), Ok(value)) = (name, value) {
            map.append(name, value);
        }
    }
    Ok(map)
}

fn run(data: &[u8]) -> Result<()> {
    let mut u = Unstructured::new(data);
    let mut profile = HeaderEdits::default();
    for _ in 0..u.int_in_range(0..=3)? {
        profile.set.insert(name(&mut u)?, value(&mut u)?);
    }
    for _ in 0..u.int_in_range(0..=2)? {
        profile.remove.insert(name(&mut u)?);
    }
    for _ in 0..u.int_in_range(0..=2)? {
        profile.strip_response.insert(name(&mut u)?);
    }
    let mut credentials = BTreeSet::new();
    for credential in CREDENTIALS {
        if u.arbitrary()? {
            credentials.insert(credential.to_owned());
        }
    }
    let (mut request, mut answer) = (headers(&mut u)?, headers(&mut u)?);
    let named = profile.credentials();
    if profile.validate(&credentials).is_err() {
        return Ok(());
    }
    assert!(
        named
            .iter()
            .all(|credential| credentials.contains(*credential))
    );

    let shown = |credential: &str| {
        credentials
            .contains(credential)
            .then(|| format!("fake_value_{credential}"))
    };
    let hosts = HostRule::parse("api.example.com").expect("a host rule");
    edit_headers(hosts, &profile, &shown, &mut request, &mut answer)
        .expect("a profile that passed its check builds");
    // A later spelling of the same name replaces an earlier one.
    let mut expected = BTreeMap::new();
    for (header, value) in &profile.set {
        let mut written = value.clone();
        for credential in &credentials {
            written = written.replace(
                &format!("{{{credential}}}"),
                &format!("fake_value_{credential}"),
            );
        }
        let header = HeaderName::from_bytes(header.as_bytes()).expect("a checked name");
        expected.insert(header.as_str().to_owned(), written);
    }
    for (header, written) in &expected {
        let values: Vec<_> = request.get_all(header.as_str()).iter().collect();
        assert_eq!(values, [written.as_str()], "{header}");
    }
    for header in &profile.remove {
        assert!(!request.contains_key(header.as_str()), "{header}");
    }
    for header in &profile.strip_response {
        assert!(!answer.contains_key(header.as_str()), "{header}");
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = run(data);
});
