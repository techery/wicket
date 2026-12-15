#![no_main]
//! Allow and deny lists, and the reasons a refusal carries. Lists arrive
//! while a command runs; a host name comes from the command, and a reason is
//! repeated to it.
use libfuzzer_sys::{
    arbitrary::{Result, Unstructured},
    fuzz_target,
};
use std::collections::{BTreeMap, BTreeSet};
use wicket_egress::{
    fuzzing::{lists, reason},
    valid_deny_entry, valid_entry,
};

const REASON_LIMIT: usize = 300;

// One line of printable text: no control characters, no whitespace but
// single spaces between words, and a bounded length. The cut at the limit
// may leave one space at the end.
fn one_line(text: &str) {
    assert!(text.chars().count() <= REASON_LIMIT);
    assert!(
        !text
            .chars()
            .any(|c| c.is_control() || (c.is_whitespace() && c != ' '))
    );
    assert!(!text.starts_with(' ') && !text.contains("  "));
}

fn run(data: &[u8]) -> Result<()> {
    let mut u = Unstructured::new(data);
    let mut allow = BTreeSet::new();
    for _ in 0..u.int_in_range(0..=3)? {
        allow.insert(u.arbitrary::<String>()?);
    }
    let mut deny = BTreeMap::new();
    for _ in 0..u.int_in_range(0..=3)? {
        deny.insert(u.arbitrary::<String>()?, u.arbitrary::<String>()?);
    }
    let host: &str = u.arbitrary()?;
    let (port, default_port) = (u.arbitrary::<u16>()?, u.arbitrary::<u16>()?);

    for why in deny.values() {
        let told = reason(why);
        one_line(&told);
        assert_eq!(reason(&told), told.trim_end());
    }
    let valid = allow.iter().all(|entry| valid_entry(entry))
        && deny.keys().all(|entry| valid_deny_entry(entry));
    let Ok((denied, _)) = lists(&allow, &deny, host, port, default_port) else {
        assert!(!valid);
        return Ok(());
    };
    assert!(valid);
    // A refusal of every host, or of every host on this port, refuses this one.
    if deny.contains_key("*") || deny.contains_key(&format!("*:{port}")) {
        assert!(denied.is_some());
    }
    if let Some(told) = denied {
        one_line(&told);
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = run(data);
});
