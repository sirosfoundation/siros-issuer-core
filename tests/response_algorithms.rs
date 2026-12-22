//! Both response key-management modes (siros-vc#147 / issuer-core#94):
//! direct ECDH-ES derives the CEK; ECDH-ES+A256KW derives a KEK and wraps
//! the CEK. Sources of truth: RFC 7518 §4.6 and jose-rs's independent
//! encrypted-key contract — direct mode carries no encrypted key, wrapped
//! mode requires one.

use siros_issuer_core::response::{
    decrypt_request, encrypt_response_with_alg_and_curve, ALG_ECDH_ES, ALG_ECDH_ES_A256KW,
};

fn recipient(curve: &str, alg: &str) -> jose_rs::jwk::Jwk {
    let mut key = jose_rs::jwk::generate_ec(curve).expect("recipient key");
    key.alg = Some(alg.to_owned());
    key.use_ = Some("enc".to_owned());
    key.key_ops = Some(vec!["deriveKey".to_owned()]);
    key
}

fn encrypt(recipient: &jose_rs::jwk::Jwk, alg: &str) -> String {
    encrypt_response_with_alg_and_curve(
        &recipient.to_public_jwk(),
        br#"{"credential":"both-modes"}"#,
        None,
        jose_rs::algorithm::JweEncryption::A128GCM,
        alg,
        None,
    )
    .expect("response encrypts")
}

fn header(jwe: &str) -> serde_json::Value {
    let protected = jwe.split('.').next().expect("protected header");
    serde_json::from_slice(&siros_issuer_core::sdjwt_issue::b64u_decode(protected).unwrap())
        .expect("header JSON")
}

#[test]
fn direct_agreement_stays_the_default_and_carries_no_encrypted_key() {
    let recipient = recipient("P-256", ALG_ECDH_ES);
    let jwe = encrypt(&recipient, ALG_ECDH_ES);
    assert_eq!(header(&jwe)["alg"], ALG_ECDH_ES);
    assert_eq!(jwe.split('.').nth(1), Some(""));
    assert_eq!(
        decrypt_request(&jwe, &recipient).expect("direct response decrypts"),
        br#"{"credential":"both-modes"}"#.to_vec()
    );
}

#[test]
fn wrapped_agreement_round_trips_on_p256() {
    let recipient = recipient("P-256", ALG_ECDH_ES_A256KW);
    let jwe = encrypt(&recipient, ALG_ECDH_ES_A256KW);
    assert_eq!(header(&jwe)["alg"], ALG_ECDH_ES_A256KW);
    let encrypted_key = jwe.split('.').nth(1).expect("encrypted-key segment");
    assert!(!encrypted_key.is_empty(), "the CEK is wrapped, not direct");
    assert_eq!(header(&jwe)["epk"]["crv"], "P-256");
    assert!(header(&jwe)["epk"].get("d").is_none());
    assert_eq!(
        decrypt_request(&jwe, &recipient).expect("wrapped response decrypts"),
        br#"{"credential":"both-modes"}"#.to_vec()
    );
}

#[test]
fn wrapped_agreement_follows_the_wallet_curve_on_p384() {
    let recipient = recipient("P-384", ALG_ECDH_ES_A256KW);
    let jwe = encrypt(&recipient, ALG_ECDH_ES_A256KW);
    assert_eq!(header(&jwe)["alg"], ALG_ECDH_ES_A256KW);
    assert_eq!(header(&jwe)["epk"]["crv"], "P-384");
    assert!(!jwe.split('.').nth(1).unwrap_or_default().is_empty());
    assert_eq!(
        decrypt_request(&jwe, &recipient).expect("P-384 response decrypts"),
        br#"{"credential":"both-modes"}"#.to_vec()
    );
}

#[test]
fn an_unsupported_key_management_algorithm_refuses() {
    let recipient = recipient("P-256", "RSA-OAEP");
    let error = encrypt_response_with_alg_and_curve(
        &recipient.to_public_jwk(),
        b"{}",
        None,
        jose_rs::algorithm::JweEncryption::A128GCM,
        "RSA-OAEP",
        None,
    )
    .expect_err("an unadvertised algorithm refuses");
    assert!(error.to_string().contains("RSA-OAEP"), "{error}");
}

#[test]
fn a_wrapped_message_without_an_encrypted_key_refuses() {
    let recipient = recipient("P-256", ALG_ECDH_ES_A256KW);
    let jwe = encrypt(&recipient, ALG_ECDH_ES_A256KW);
    let mut parts: Vec<&str> = jwe.split('.').collect();
    parts[1] = "";
    let forged = parts.join(".");
    let error = decrypt_request(&forged, &recipient)
        .expect_err("a wrapped message requires its encrypted key");
    assert!(
        error.to_string().contains("encrypted key is required"),
        "{error}"
    );
}

#[test]
fn recipient_private_material_refuses_in_both_modes() {
    for alg in [ALG_ECDH_ES, ALG_ECDH_ES_A256KW] {
        let recipient = recipient("P-256", alg);
        let error = encrypt_response_with_alg_and_curve(
            &recipient,
            b"{}",
            None,
            jose_rs::algorithm::JweEncryption::A128GCM,
            alg,
            None,
        )
        .expect_err("a public-shape recipient never carries private material");
        assert_eq!(error.code, "invalid_input", "{alg}: {error}");
        assert!(error.to_string().contains("private material"));
    }
}

#[test]
fn recipient_policy_failures_are_invalid_input() {
    for (use_, key_ops) in [("sig", "deriveKey"), ("enc", "sign")] {
        let mut recipient = recipient("P-256", ALG_ECDH_ES_A256KW);
        recipient.use_ = Some(use_.to_owned());
        recipient.key_ops = Some(vec![key_ops.to_owned()]);
        let error = encrypt_response_with_alg_and_curve(
            &recipient.to_public_jwk(),
            b"{}",
            None,
            jose_rs::algorithm::JweEncryption::A128GCM,
            ALG_ECDH_ES_A256KW,
            None,
        )
        .expect_err("an incompatible recipient key refuses");
        assert_eq!(error.code, "invalid_input", "{error}");
    }
}

#[test]
fn a_direct_message_with_an_encrypted_key_refuses() {
    let recipient = recipient("P-256", ALG_ECDH_ES);
    let jwe = encrypt(&recipient, ALG_ECDH_ES);
    let mut parts: Vec<&str> = jwe.split('.').collect();
    parts[1] = "d3Jvbmc";
    let forged = parts.join(".");
    let error = decrypt_request(&forged, &recipient)
        .expect_err("direct agreement requires an empty encrypted-key segment");
    assert!(error.to_string().contains("empty encrypted-key"), "{error}");
}

#[test]
fn wrapped_decryption_keeps_the_gcm_allow_list() {
    for enc in [
        jose_rs::algorithm::JweEncryption::A128CbcHs256,
        jose_rs::algorithm::JweEncryption::A192GCM,
    ] {
        let recipient = recipient("P-256", ALG_ECDH_ES_A256KW);
        let jwe = jose_rs::jwe::compact::encrypt_with_jwk(
            &recipient.to_public_jwk(),
            b"not an advertised content algorithm",
            enc,
        )
        .expect("the negative fixture encrypts");
        let error = decrypt_request(&jwe, &recipient)
            .expect_err("non-GCM content encryption remains refused");
        assert!(error.to_string().contains("A128GCM or A256GCM"), "{error}");
    }
}
