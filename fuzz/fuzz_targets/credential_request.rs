#![no_main]

use libfuzzer_sys::fuzz_target;
use siros_issuer_core::oid4vci::CredentialRequest;

fuzz_target!(|data: &[u8]| {
    // The protocol parser must reject malformed shapes without panicking.
    let _ = serde_json::from_slice::<CredentialRequest>(data);
});
