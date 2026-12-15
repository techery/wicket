#![no_main]
//! Request rules (`GET,HEAD /repos/*/git/**`) and the requests they are
//! matched against. A profile writes the rules; the sandboxed command writes
//! the method and the path.
use libfuzzer_sys::{
    arbitrary::{Result, Unstructured},
    fuzz_target,
};
use wicket_egress::{
    fuzzing::{request_policy, request_rule},
    valid_request_rule,
};
use wicket_net::HostRule;

// A path that every parser reads the same way: no dot segments, no empty
// segment but a trailing slash, and nothing encoded or escaped that a server
// could take for a separator or a dot.
fn plain(path: &str) -> bool {
    let Some(rest) = path.strip_prefix('/') else {
        return false;
    };
    let lower = path.to_ascii_lowercase();
    let segments: Vec<&str> = rest.split('/').collect();
    !path.contains(['\\', ';'])
        && !["%2f", "%5c", "%2e", "%00", "%3b"]
            .iter()
            .any(|code| lower.contains(code))
        && segments
            .iter()
            .enumerate()
            .all(|(index, segment)| match *segment {
                "." | ".." => false,
                "" => index + 1 == segments.len(),
                _ => true,
            })
}

fn run(data: &[u8]) -> Result<()> {
    let mut u = Unstructured::new(data);
    let rule: &str = u.arbitrary()?;
    let method: &str = u.arbitrary()?;
    let path: &str = u.arbitrary()?;
    let allows = request_rule(rule, method, path);
    assert_eq!(allows.is_some(), valid_request_rule(rule));
    let hosts = HostRule::parse("git.example.com").expect("a host rule");
    let Some(answer) = request_policy(hosts, &[rule.to_owned()], method, path) else {
        assert!(allows.is_none());
        return Ok(());
    };
    // A ruled host serves a request only when the rule allows it, and only
    // on a path no server could read as another.
    assert_eq!(
        answer.is_ok(),
        allows == Some(true) && plain(path),
        "{answer:?}"
    );
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = run(data);
});
