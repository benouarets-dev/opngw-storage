#![no_main]
//! S3 request bodies and headers: the XML reader, `aws-chunked` decoding (signed and unsigned, fed
//! in two pieces) and SigV4 verification never panic; escaped text reads back unchanged.

use http::{HeaderMap, HeaderValue, Method};
use libfuzzer_sys::fuzz_target;
use opngw_storage::chunked::Decoder;
use opngw_storage::sigv4::{self, Signer};
use opngw_storage::xml;

fuzz_target!(|data: &[u8]| {
    let _ = xml::parse(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let document = format!("<Key>{}</Key>", xml::escape(text));
        let element = xml::parse(document.as_bytes()).expect("escaped text is accepted");
        assert_eq!(element.text, text);
    }

    let split = data
        .first()
        .map_or(0, |b| usize::from(*b) % (data.len() + 1));
    let signer = Signer::new("secret", "20130524T000000Z", "us-east-1");
    for (signer, trailer) in [(None, true), (Some(signer), false)] {
        let mut decoder = Decoder::new(signer, "seed", trailer);
        let mut out = Vec::new();
        if decoder.feed(&data[..split], &mut out).is_ok()
            && decoder.feed(&data[split..], &mut out).is_ok()
        {
            assert!(out.len() <= data.len());
            let _ = decoder.finish();
        }
    }

    let mut headers = HeaderMap::new();
    if let Ok(value) = HeaderValue::from_bytes(data) {
        headers.insert("authorization", value.clone());
        headers.insert("x-amz-date", HeaderValue::from_static("20130524T000000Z"));
        headers.insert("x-amz-content-sha256", value);
    }
    let text = String::from_utf8_lossy(data);
    let request = sigv4::Request {
        method: &Method::GET,
        path: &text,
        query: &text,
        headers: &headers,
    };
    let now = time::OffsetDateTime::UNIX_EPOCH;
    assert!(sigv4::verify(&request, now, &|_| Some("secret".to_owned())).is_err());
});
