#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

static RECIPIENT: LazyLock<jose_rs::jwk::Jwk> =
    LazyLock::new(|| jose_rs::jwk::generate_ec("P-256").expect("fuzz recipient key"));

fuzz_target!(|data: &[u8]| {
    if let Ok(candidate) = std::str::from_utf8(data) {
        // Arbitrary input must return, never panic, allocate without bound,
        // or accept a malformed JWE shape.
        let _ = siros_issuer_core::response::decrypt_response(candidate, &RECIPIENT);
    }
});
