#![no_main]
//! The PostgreSQL wire protocol as the service reads it: the first packet a
//! client sends, and the messages a server sends before the relay starts.
//! What parses, written out again, reads the same; a read takes exactly one
//! packet off the stream, and no more memory than the limit.
use libfuzzer_sys::fuzz_target;
use wicket_service_postgres::fuzzing::{
    First, MAX_MESSAGE, MAX_STARTUP, authentication, backend_key, backend_key_data, cancel_request,
    error_fields, error_response, first, parameters, read_first, read_message, startup,
};

const SSL_REQUEST: [u8; 4] = [0x04, 0xd2, 0x16, 0x2f];
const GSSENC_REQUEST: [u8; 4] = [0x04, 0xd2, 0x16, 0x30];

fn first_packet(packet: &[u8]) {
    match first(packet) {
        Ok(First::SslRequest) => assert_eq!(packet, SSL_REQUEST),
        Ok(First::GssEncRequest) => assert_eq!(packet, GSSENC_REQUEST),
        Ok(First::Cancel { pid, key }) => {
            assert!((4..=256).contains(&key.len()));
            assert_eq!(&cancel_request(pid, &key)[4..], packet);
        }
        Ok(First::Startup { version, body }) => {
            assert_eq!(packet[..4], version.to_be_bytes());
            assert_eq!(&packet[4..], body);
            if let Ok(found) = parameters(&body) {
                let pairs: Vec<(&str, &str)> = found
                    .iter()
                    .map(|(name, value)| (name.as_str(), value.as_str()))
                    .collect();
                assert_eq!(&startup(version, &pairs)[4..], packet);
            }
        }
        Err(_) => {}
    }
}

fuzz_target!(|data: &[u8]| {
    first_packet(data);

    let (read, left) = read_first(data);
    if let Ok(packet) = read {
        let length = u32::from_be_bytes(data[..4].try_into().expect("four bytes"));
        assert!((8..=MAX_STARTUP).contains(&length));
        let length = length as usize;
        assert_eq!(left, data.len() - length);
        assert_eq!(first(&data[4..length]), Ok(packet));
    }

    let (read, left) = read_message(data, MAX_MESSAGE);
    if let Ok((kind, body)) = read {
        assert_eq!(kind, data[0]);
        assert!(body.len() <= MAX_MESSAGE as usize);
        assert_eq!(&data[5..5 + body.len()], body);
        assert_eq!(left, data.len() - 5 - body.len());
    }

    if let Ok(message) = authentication(data) {
        let length = u32::from_be_bytes(message[1..5].try_into().expect("four bytes"));
        assert_eq!(length as usize, message.len() - 1);
        assert_eq!(authentication(&message[5..]), Ok(message.clone()));
    }
    if let Ok(fields) = error_fields(data) {
        assert_eq!(error_fields(&error_response(&fields)[5..]), Ok(fields));
    }
    if let Ok((pid, key)) = backend_key(data) {
        assert_eq!(&backend_key_data(pid, &key)[5..], data);
    }
});
