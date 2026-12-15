#![no_main]
//! Credentials put into a body as it streams. However the body is cut into
//! chunks, what leaves is what replacing every stand-in in the whole body at
//! once gives, and nothing more than a stand-in's length is held back.
use libfuzzer_sys::{
    arbitrary::{Result, Unstructured},
    fuzz_target,
};
use wicket_egress::fuzzing::{Pairs, replace_all, substitute};

// Only equality matters to the scan, so four letters lose nothing and make
// stand-ins that overlap, repeat and begin one another common.
fn letters(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().map(|b| b"abcd"[usize::from(b % 4)]).collect()
}

fn run(data: &[u8]) -> Result<()> {
    let mut u = Unstructured::new(data);
    let mut pairs = Pairs::new();
    for _ in 0..u.int_in_range(1..=4)? {
        // A stand-in is never empty.
        let length = u.int_in_range(1..=8)?;
        let from = letters(u.bytes(length)?);
        let length = u.int_in_range(0..=8)?;
        pairs.push((from, u.bytes(length)?.to_vec()));
    }
    let mut cuts = Vec::new();
    for _ in 0..u.int_in_range(0..=8)? {
        cuts.push(u.arbitrary::<u16>()?);
    }
    let body = letters(u.take_rest());
    let mut cuts: Vec<usize> = cuts
        .into_iter()
        .map(|cut| usize::from(cut) % (body.len() + 1))
        .collect();
    cuts.sort_unstable();
    cuts.push(body.len());

    let whole = replace_all(&body, &pairs);
    let longest = pairs.iter().map(|(from, _)| from.len()).max().unwrap_or(0);
    let (mut out, mut held, mut at) = (Vec::new(), Vec::new(), 0);
    for cut in cuts {
        held.extend_from_slice(&body[at..cut]);
        at = cut;
        let (sent, rest) = substitute(&held, &pairs, false);
        assert!(rest.len() < longest, "held back more than a stand-in");
        out.extend(sent);
        held = rest;
    }
    let (sent, rest) = substitute(&held, &pairs, true);
    assert!(rest.is_empty());
    out.extend(sent);
    assert_eq!(
        out,
        whole,
        "pairs {pairs:?}, body {:?}",
        String::from_utf8_lossy(&body)
    );
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = run(data);
});
