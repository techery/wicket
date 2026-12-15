//! What a decider sends: a hello and verdicts. Neither may panic the proxy,
//! and a verdict that passes the proxy's checks must be one it can carry
//! out: applying it to a request's headers succeeds, and leaves the headers
//! that frame the request as they were.
#![no_main]

use libfuzzer_sys::fuzz_target;
use wicket_egress::fuzzing::{
    HeaderMap, HeaderValue, decider_apply, decider_hello, decider_invalid, decider_verdict,
};
use wicket_egress::{Question, Verdict};

fuzz_target!(|data: &[u8]| {
    let _ = decider_hello(data);
    let Ok((id, verdict)) = decider_verdict(data) else {
        return;
    };
    let request = Question {
        id,
        method: "POST".into(),
        host: "api.example.com".into(),
        port: 443,
        path: "/v1".into(),
        secure: true,
        ..Question::default()
    };
    let connection = Question::connection(id, "api.example.com", 443);
    for (question, after_body) in [(&request, false), (&request, true), (&connection, false)] {
        if decider_invalid(&verdict, question, after_body).is_some() {
            continue;
        }
        let Verdict::Allow(allowance) = &verdict else {
            continue;
        };
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("api.example.com"));
        headers.insert("content-length", HeaderValue::from_static("4"));
        headers.insert("x-api-key", HeaderValue::from_static("client"));
        decider_apply(&mut headers, allowance, true)
            .expect("a verdict that passed the checks is carried out");
        assert_eq!(headers["host"], "api.example.com");
        assert_eq!(headers["content-length"], "4");
        if allowance.credential.is_some() {
            assert!(headers.get("x-api-key").is_none());
        }
    }
});
