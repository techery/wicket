#![no_main]
//! Masks: what the command is shown of a credential with a secret inside it,
//! by an extract pattern or as a signed token. A profile writes the mask; the
//! value is the credential's, as its source printed it.
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use libfuzzer_sys::{
    arbitrary::{Result, Unstructured},
    fuzz_target,
};
use std::cell::Cell;
use wicket_egress::{
    Mask,
    fuzzing::{mask, replace_all},
};

const CLAIMS: [&str; 5] = ["sub", "jti", "session", "aud", "n"];

// Three base64url parts, the first two JSON objects: a token for the mask to
// take apart, with claims of either kind.
fn token(u: &mut Unstructured<'_>) -> Result<String> {
    let header = serde_json::json!({"alg": u.arbitrary::<String>()?});
    let mut payload = serde_json::Map::new();
    for _ in 0..u.int_in_range(0..=4)? {
        let name = CLAIMS[u.choose_index(CLAIMS.len())?];
        let value = match u.arbitrary::<bool>()? {
            true => serde_json::Value::from(u.arbitrary::<String>()?),
            false => serde_json::Value::from(u.arbitrary::<i64>()?),
        };
        payload.insert(name.to_owned(), value);
    }
    let segment = |value: &serde_json::Value| URL_SAFE_NO_PAD.encode(value.to_string());
    let signature = URL_SAFE_NO_PAD.encode(u.arbitrary::<&[u8]>()?);
    Ok(format!(
        "{}.{}.{signature}",
        segment(&header),
        segment(&payload.into())
    ))
}

fn run(data: &[u8]) -> Result<()> {
    let mut u = Unstructured::new(data);
    let (chosen, real) = match u.int_in_range(0..=3)? {
        0 => (None, u.arbitrary::<String>()?),
        1 => {
            let extract = Some(u.arbitrary::<String>()?);
            let chosen = Mask {
                extract,
                ..Mask::default()
            };
            (Some(chosen), u.arbitrary::<String>()?)
        }
        kind => {
            let mut claims = Vec::new();
            for _ in 0..u.int_in_range(0..=3)? {
                claims.push(CLAIMS[u.choose_index(CLAIMS.len())?].to_owned());
            }
            let real = match kind {
                2 => token(&mut u)?,
                _ => u.arbitrary::<String>()?,
            };
            let chosen = Mask {
                jwt: true,
                claims,
                ..Mask::default()
            };
            (Some(chosen), real)
        }
    };
    // The stand-ins have to be told apart from the rest of the value.
    if real.contains("fake_value_") {
        return Ok(());
    }
    let next = Cell::new(0);
    let mint = |_: usize| {
        next.set(next.get() + 1);
        Ok(format!("fake_value_{:04}", next.get()))
    };
    let Ok((shown, pairs, stand_ins)) = mask(chosen.as_ref(), &real, &mint) else {
        return Ok(());
    };
    let pair = (shown.clone().into_bytes(), real.clone().into_bytes());
    match &chosen {
        None => {
            assert_eq!(pairs, [pair]);
            assert_eq!(stand_ins, [shown]);
        }
        Some(Mask { jwt: false, .. }) => {
            // Each stand-in stands in the value, and putting back what each
            // stands for gives the value again.
            assert_eq!(pairs.len(), stand_ins.len());
            assert!(
                stand_ins
                    .iter()
                    .all(|stand_in| shown.contains(stand_in.as_str()))
            );
            assert_eq!(replace_all(shown.as_bytes(), &pairs), real.as_bytes());
        }
        Some(_) => {
            assert_eq!(pairs.first(), Some(&pair));
            assert_eq!(shown.split('.').count(), 3);
        }
    }
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let _ = run(data);
});
