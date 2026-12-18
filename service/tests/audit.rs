//! RFC 8417 audit emission (issue #92): startup validation, signed wire
//! records and chain linkage, delivery posture, and signing-key reload.
//! Sources of truth: RFC 8417's secevent+jwt payload, go-siros-set's
//! prev/bseq chain contract, and the issuer's fail-closed configuration rule.

use std::sync::Arc;

use serde_json::{json, Value};
use siros_issuer_core::signer::Signer as _;
use siros_issuer_service::audit::{Audit, AuditCfg};
use siros_issuer_service::config::SigningCfg;
use siros_issuer_service::credentials::HotSigning;
use siros_issuer_service::signers::{kryptering_algorithm, AlgTaggedSigner};
use url::Url;

fn hot() -> Arc<HotSigning> {
    HotSigning::boot(&SigningCfg::default())
        .expect("dev signing set")
        .0
}

fn issuer_base() -> Url {
    Url::parse("https://issuer.example.org").expect("issuer URL")
}

fn file_cfg(path: &std::path::Path, fail_closed: bool) -> Option<AuditCfg> {
    Some(AuditCfg {
        destination: Some(format!("file://{}", path.display())),
        fail_closed,
        issuer: None,
        kid: Some("issuer-audit-1".to_owned()),
    })
}

fn verifier(signer: &AlgTaggedSigner) -> kryptering::SoftwareVerifier {
    let jwk = signer.public_jwk().expect("public JWK");
    let jose_alg = match signer.alg() {
        "ES256" => jose_rs::JwsAlgorithm::ES256,
        "ES384" => jose_rs::JwsAlgorithm::ES384,
        other => panic!("unexpected test algorithm {other}"),
    };
    let key = jose_rs::jwk::jwk_to_signature_key(&jwk, jose_alg, jose_rs::jwk::JwkOp::Verify)
        .expect("public verification key");
    kryptering::SoftwareVerifier::new(kryptering_algorithm(signer.alg()), key)
        .expect("software verifier")
}

fn header(jws: &str) -> Value {
    let protected = jws.split('.').next().expect("protected header");
    serde_json::from_slice(&siros_set::b64u_decode(protected).expect("header base64url"))
        .expect("header JSON")
}

fn records(path: &std::path::Path, signer: &AlgTaggedSigner) -> Vec<(String, Value, Value)> {
    let verifier = verifier(signer);
    std::fs::read_to_string(path)
        .expect("audit log")
        .lines()
        .map(|line| {
            let line: Value = serde_json::from_str(line).expect("secevent log line");
            assert_eq!(line["type"], "secevent");
            let jws = line["jws"].as_str().expect("compact JWS").to_owned();
            let record = siros_set::parse_and_verify(&jws, &|input, signature| {
                kryptering::Verifier::verify(&verifier, input, signature)
                    .expect("verification runs")
            })
            .expect("the audit signature verifies");
            let header = header(&jws);
            (jws, header, record.payload)
        })
        .collect()
}

#[test]
fn absent_audit_is_inert_and_bad_destinations_refuse_boot() {
    let signing = hot();
    assert!(
        Audit::from_config(&None, signing.clone(), &issuer_base())
            .expect("absent config")
            .is_none(),
        "an absent section constructs no emitter"
    );

    let directory = tempfile::tempdir().expect("tempdir");
    let cases = [
        "kafka://audit".to_owned(),
        "https://collector.example.org/audit".to_owned(),
        format!(
            "file://{}",
            directory.path().join("missing/audit.log").display()
        ),
        format!("unix://{}", directory.path().join("missing.sock").display()),
    ];
    for destination in cases {
        let cfg = Some(AuditCfg {
            destination: Some(destination.clone()),
            ..Default::default()
        });
        let error = match Audit::from_config(&cfg, signing.clone(), &issuer_base()) {
            Err(error) => error,
            Ok(_) => panic!("invalid destinations fail startup"),
        };
        assert_eq!(error.code, "configuration", "{destination}");
    }

    let error = toml::from_str::<AuditCfg>("destination = 'stderr'\nfailclose = true")
        .expect_err("a misspelled audit key refuses the parse");
    assert!(error.to_string().contains("unknown field"));
}

#[test]
fn events_are_signed_identifier_only_records_in_one_chain() {
    let directory = tempfile::tempdir().expect("tempdir");
    let path = directory.path().join("audit.jsonl");
    let signing = hot();
    let audit = Audit::from_config(&file_cfg(&path, false), signing.clone(), &issuer_base())
        .expect("audit config")
        .expect("emitter configured");

    audit
        .status_allocated("urn:eudi:pid:1", "41")
        .expect("allocation");
    audit
        .credential_issued("urn:eudi:pid:1", "41")
        .expect("issued");
    audit
        .credential_failed("urn:eudi:pid:1", "invalid_proof")
        .expect("failed");

    let records = records(&path, signing.snapshot().credential.as_ref());
    assert_eq!(records.len(), 3);
    let expected = [
        (
            "urn:siros:audit:status:allocated",
            json!({"configuration_id": "urn:eudi:pid:1", "status_index": "41"}),
        ),
        (
            "urn:siros:audit:credential:issued",
            json!({"configuration_id": "urn:eudi:pid:1", "status_index": "41"}),
        ),
        (
            "urn:siros:audit:credential:failed",
            json!({"configuration_id": "urn:eudi:pid:1", "code": "invalid_proof"}),
        ),
    ];
    let mut previous_jws: Option<&str> = None;
    for (index, ((jws, header, payload), (uri, event_data))) in
        records.iter().zip(expected).enumerate()
    {
        assert_eq!(header["typ"], "secevent+jwt");
        assert_eq!(header["kid"], "issuer-audit-1");
        assert_eq!(header["alg"], "ES256");
        assert_eq!(payload["iss"], "https://issuer.example.org");
        assert_eq!(payload["events"].as_object().expect("events").len(), 1);
        assert_eq!(payload["events"][uri], event_data);
        assert_eq!(payload["bseq"].as_u64().unwrap_or(0), index as u64);
        let expected_prev = previous_jws
            .map(|jws| siros_set::sha256_hex(jws.as_bytes()))
            .unwrap_or_default();
        assert_eq!(payload["prev"].as_str().unwrap_or_default(), expected_prev);
        previous_jws = Some(jws.as_str());
    }
}

#[test]
fn delivery_errors_follow_the_configured_posture() {
    for (fail_closed, expected) in [(false, None), (true, Some("transport"))] {
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("audit.jsonl");
        let audit = Audit::from_config(&file_cfg(&path, fail_closed), hot(), &issuer_base())
            .expect("destination opens at boot")
            .expect("emitter configured");

        // The boot probe succeeded; now make the same path unopenable as a
        // file. Delivery must fail at emission time, not at construction.
        std::fs::remove_file(&path).expect("remove boot-probe file");
        std::fs::create_dir(&path).expect("directory blocks the file open");
        let result = audit.status_allocated("urn:eudi:pid:1", "7");
        match expected {
            None => result.expect("fail-open preserves the audited operation"),
            Some(code) => {
                let error = result.expect_err("fail-closed refuses the audited operation");
                assert_eq!(error.code, code);
            }
        }
    }
}

#[test]
fn audit_signing_follows_the_hot_generation_and_its_curve() {
    let directory = tempfile::tempdir().expect("tempdir");
    let key_path = directory.path().join("signing.jwk");
    let old_jwk = jose_rs::jwk::generate_ec("P-256").expect("P-256 key");
    std::fs::write(&key_path, serde_json::to_vec(&old_jwk).expect("JWK JSON"))
        .expect("write initial key");
    let signing = HotSigning::boot(&SigningCfg {
        jwk_path: Some(key_path.clone()),
        ..Default::default()
    })
    .expect("boot signing")
    .0;
    let old_signer = signing.snapshot().credential.clone();

    let path = directory.path().join("audit.jsonl");
    let audit = Audit::from_config(&file_cfg(&path, false), signing.clone(), &issuer_base())
        .expect("audit config")
        .expect("emitter configured");
    audit
        .status_allocated("urn:eudi:pid:1", "1")
        .expect("old key");

    let new_jwk = jose_rs::jwk::generate_ec("P-384").expect("P-384 key");
    std::fs::write(&key_path, serde_json::to_vec(&new_jwk).expect("JWK JSON")).expect("rotate key");
    signing
        .reload_with(|fresh| audit.key_reloaded(fresh.credential.alg()))
        .expect("valid signing generation swaps after its audit event");
    let new_signer = signing.snapshot().credential.clone();
    audit
        .credential_issued("urn:eudi:pid:1", "2")
        .expect("new key");

    let content = std::fs::read_to_string(&path).expect("audit log");
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 3);
    let first: Value = serde_json::from_str(lines[0]).expect("first line");
    let second: Value = serde_json::from_str(lines[1]).expect("second line");
    let third: Value = serde_json::from_str(lines[2]).expect("third line");
    let first_jws = first["jws"].as_str().expect("first JWS");
    let second_jws = second["jws"].as_str().expect("second JWS");
    let third_jws = third["jws"].as_str().expect("third JWS");
    assert_eq!(header(first_jws)["alg"], "ES256");
    assert_eq!(
        header(second_jws)["alg"],
        "ES256",
        "the pre-swap reload event signs with the still-live old generation"
    );
    assert_eq!(header(third_jws)["alg"], "ES384");

    for (jws, signer) in [
        (first_jws, old_signer.clone()),
        (second_jws, old_signer),
        (third_jws, new_signer),
    ] {
        let verifier = verifier(signer.as_ref());
        let record = siros_set::parse_and_verify(jws, &|input, signature| {
            kryptering::Verifier::verify(&verifier, input, signature).expect("verification runs")
        })
        .expect("each record verifies under its own generation");
        if jws == second_jws {
            assert_eq!(
                record.payload["events"]["urn:siros:audit:key:reloaded"]["alg"],
                "ES384"
            );
        }
    }
}

#[test]
fn fail_closed_reload_audit_keeps_the_previous_generation() {
    let directory = tempfile::tempdir().expect("tempdir");
    let key_path = directory.path().join("signing.jwk");
    let old_jwk = jose_rs::jwk::generate_ec("P-256").expect("P-256 key");
    std::fs::write(&key_path, serde_json::to_vec(&old_jwk).expect("JWK JSON"))
        .expect("write initial key");
    let signing = HotSigning::boot(&SigningCfg {
        jwk_path: Some(key_path.clone()),
        ..Default::default()
    })
    .expect("boot signing")
    .0;

    let path = directory.path().join("audit.jsonl");
    let audit = Audit::from_config(&file_cfg(&path, true), signing.clone(), &issuer_base())
        .expect("audit config")
        .expect("emitter configured");
    std::fs::remove_file(&path).expect("remove boot-probe file");
    std::fs::create_dir(&path).expect("directory blocks audit delivery");

    let new_jwk = jose_rs::jwk::generate_ec("P-384").expect("P-384 key");
    std::fs::write(&key_path, serde_json::to_vec(&new_jwk).expect("JWK JSON"))
        .expect("rotate key on disk");
    let error = signing
        .reload_with(|fresh| audit.key_reloaded(fresh.credential.alg()))
        .expect_err("fail-closed audit delivery refuses the reload");
    assert_eq!(error.code, "transport");
    assert_eq!(
        signing.snapshot().credential.alg(),
        "ES256",
        "the previous generation stays live when its audit cannot be delivered"
    );
}
