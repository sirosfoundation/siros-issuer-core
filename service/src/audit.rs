//! The audit emission seam (issue #92): credential and status outcomes as
//! RFC 8417 SETs — the `siros-set` crate's Emitter, sharing the issuer's
//! signing key (the alg-tagged signer, HSM path included).
//!
//! The configuration decides whether emission exists at all: `[audit]`
//! absent ⇒ no emitter, zero overhead, observable behavior unchanged.
//! Present ⇒ an `siros_set::Emitter` writing secevent lines to the
//! configured destination, and a DELIVERY error refuses the operation
//! being audited only when `fail_closed` is set (a failed audit write
//! never silently degrades to stderr).
//!
//! PII discipline: event data carries IDENTIFIERS only — configuration
//! ids, status indices, error codes. Never claim values, never token or
//! proof material (the §13.3 rule).

use std::cell::RefCell;
use std::sync::{Arc, Mutex};

use serde::Deserialize;
use siros_set::{uris, Destination, Emitter};

use siros_issuer_core::{Error, Result};

use crate::credentials::{HotSigning, SigningSet};

/// `[audit]` — one config table, validated at boot.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditCfg {
    /// `stderr` (default), `stdout`, `file://<path>`, or `unix://<path>`.
    /// `https://<url>` is REFUSED at startup (the crate's grammar accepts
    /// it but the writer refuses at open — never a silent fallback to
    /// stderr).
    pub destination: Option<String>,
    /// Refuse the audited operation when delivery fails (default false:
    /// a failed audit write warns, never turns an accepted issuance into
    /// a denial).
    #[serde(default)]
    pub fail_closed: bool,
    /// The `iss` claim. Absent = the configured `issuer.url`.
    pub issuer: Option<String>,
    /// The JWS `kid` (defaults to `siros-audit`).
    pub kid: Option<String>,
}

#[derive(Clone)]
pub struct Audit {
    // The outer lock covers signing AND destination delivery: concurrent
    // clones cannot deliver records in an order different from prev/bseq.
    emitter: Arc<Mutex<Emitter>>,
    fail_closed: bool,
}

/// Read the credential signing generation for each audit record. The SET
/// signer asks for `algorithm()` and then `sign()` synchronously; carrying
/// that one snapshot between the two calls prevents a reload between them
/// from mixing a new JOSE alg with a signature under the previous key.
struct HotAuditSigner {
    signing: Arc<HotSigning>,
}

thread_local! {
    static AUDIT_GENERATION: RefCell<Option<Arc<SigningSet>>> = const { RefCell::new(None) };
}

impl kryptering::Signer for HotAuditSigner {
    fn algorithm(&self) -> kryptering::SignatureAlgorithm {
        let generation = self.signing.snapshot();
        let algorithm = crate::signers::kryptering_algorithm(generation.credential.alg());
        AUDIT_GENERATION.with(|slot| {
            *slot.borrow_mut() = Some(generation);
        });
        algorithm
    }

    fn sign(&self, data: &[u8]) -> kryptering::error::Result<Vec<u8>> {
        let generation = AUDIT_GENERATION
            .with(|slot| slot.borrow_mut().take())
            .unwrap_or_else(|| self.signing.snapshot());
        kryptering::Signer::sign(generation.credential.as_ref(), data)
    }
}

impl Audit {
    /// Build the emitter from config: `None` when the section is absent.
    /// `Err` is a boot refusal — an invalid destination (unknown grammar,
    /// an unopenable path, or `https:` (not yet implemented)) must fail
    /// startup, never degrade to stderr silently.
    pub fn from_config(
        cfg: &Option<AuditCfg>,
        signing: Arc<HotSigning>,
        issuer_base: &url::Url,
    ) -> Result<Option<Self>> {
        let Some(cfg) = cfg else { return Ok(None) };
        let dest_str = cfg.destination.as_deref().unwrap_or("stderr");
        let dest = Destination::parse(dest_str).map_err(|e| Error::configuration(e.to_string()))?;
        // Fail-fast at startup on the writer itself: an unopenable
        // destination (https, a missing socket, a bad file path) is a
        // boot refusal, never a silent fallback.
        let _ = dest.writer().map_err(|e| {
            Error::configuration(format!(
                "audit destination {dest_str:?} cannot be opened: {e}"
            ))
        })?;
        let issuer = cfg
            .issuer
            .clone()
            .unwrap_or_else(|| siros_issuer_core::oid4vci::issuer_identifier(issuer_base));
        let signer: Arc<dyn kryptering::Signer> = Arc::new(HotAuditSigner { signing });
        let mut emitter = Emitter::new(
            signer,
            &issuer,
            cfg.kid.as_deref().unwrap_or("siros-audit"),
            dest,
        );
        emitter.fail_closed = cfg.fail_closed;
        Ok(Some(Self {
            emitter: Arc::new(Mutex::new(emitter)),
            fail_closed: cfg.fail_closed,
        }))
    }

    fn emit(&self, uri: &str, data: serde_json::Value) -> Result<()> {
        let result = self
            .emitter
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .emit(uri, data);
        match result {
            Ok(()) => Ok(()),
            Err(e) => {
                // Always make the loss visible, including on the
                // credential_failed path where the original credential
                // error must remain the response.
                tracing::warn!(target: "audit", "audit emission failed: {e}");
                if self.fail_closed {
                    Err(Error::transport(format!(
                        "audit delivery failed (fail_closed): {e}"
                    )))
                } else {
                    Ok(())
                }
            }
        }
    }

    /// A credential was issued: `credential:issued` — the configuration id
    /// and the allocated status index, identifiers only.
    pub fn credential_issued(&self, configuration_id: &str, status_index: &str) -> Result<()> {
        self.emit(
            uris::CREDENTIAL_ISSUED,
            serde_json::json!({
                "configuration_id": configuration_id,
                "status_index": status_index,
            }),
        )
    }

    /// A credential issuance failed: `credential:failed` — the configuration
    /// id and the stable error code, identifiers only.
    pub fn credential_failed(&self, configuration_id: &str, code: &str) -> Result<()> {
        self.emit(
            uris::CREDENTIAL_FAILED,
            serde_json::json!({
                "configuration_id": configuration_id,
                "code": code,
            }),
        )
    }

    /// A deferred credential request failed before its session record could
    /// be claimed: the transaction id and stable error code, identifiers only.
    pub fn credential_failed_transaction(&self, transaction_id: &str, code: &str) -> Result<()> {
        self.emit(
            uris::CREDENTIAL_FAILED,
            serde_json::json!({
                "transaction_id": transaction_id,
                "code": code,
            }),
        )
    }

    /// A fully validated signing generation went live (before the atomic
    /// swap): the key's algorithm identifier, never key material.
    pub fn key_reloaded(&self, alg: &str) -> Result<()> {
        self.emit(uris::KEY_RELOADED, serde_json::json!({ "alg": alg }))
    }

    /// A signing reload was refused and the previous generation stayed live:
    /// the stable refusal code, never key material or file contents.
    pub fn key_reload_failed(&self, code: &str) -> Result<()> {
        self.emit(uris::KEY_RELOAD_FAILED, serde_json::json!({ "code": code }))
    }

    /// A revocation status index was allocated: `status:allocated` — the
    /// configuration id and the index, identifiers only.
    pub fn status_allocated(&self, configuration_id: &str, status_index: &str) -> Result<()> {
        self.emit(
            uris::STATUS_ALLOCATED,
            serde_json::json!({
                "configuration_id": configuration_id,
                "status_index": status_index,
            }),
        )
    }
}
