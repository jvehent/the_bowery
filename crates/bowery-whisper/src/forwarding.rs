//! Phase-9 final-1: operator-signed delegations that authorise a
//! relay agent to forward a `SqlQuery` to its pinned peers on
//! behalf of the original operator.
//!
//! See [`bowery_proto::OperatorAuthorization`] for the wire shape.
//! This module provides the signing + verification helpers; the
//! verification logic on the agent side lives in
//! [`bowery-agent`'s `respond_to_operator_command`] and uses the
//! same canonical input.

use bowery_crypto::{Fingerprint, Identity, SIGNATURE_LEN, Signature, VerifyingKey};
use bowery_proto::{OperatorAuthorization, OperatorCommand, OperatorCommandBody};
use prost::Message as _;
use sha2::{Digest, Sha256};

/// Build a signed [`OperatorAuthorization`] that authorises the
/// holder of `identity` to delegate `command` for `request_id`.
///
/// The returned authorisation:
///
/// - binds to `request_id` (must match the outer
///   `OperatorCommand.request_id`),
/// - binds to `command` via SHA-256 of its prost-encoded form, so
///   a relay can't substitute a different SQL string under an
///   authorisation issued for some other query,
/// - is timestamped with the current wall-clock to anchor the
///   skew check on the receiver,
/// - is signed by `identity`'s ML-DSA-65 key.
///
/// Encode with `prost::Message::encode_to_vec` and assign to
/// `OperatorCommand.forwarded_from_operator`.
pub fn sign_operator_authorization(
    identity: &Identity,
    request_id: &str,
    command: &OperatorCommandBody,
) -> OperatorAuthorization {
    let operator_fp = identity.fingerprint();
    let ts_unix_ms = current_unix_ms();
    let command_digest = command_body_digest(command);

    let signing_input = OperatorAuthorization::signing_input(
        operator_fp.as_bytes(),
        ts_unix_ms,
        request_id,
        &command_digest,
    );
    let signature: Signature = identity.sign(&signing_input);

    OperatorAuthorization {
        operator_fp: operator_fp.as_bytes().to_vec(),
        ts_unix_ms,
        request_id: request_id.to_string(),
        command_digest: command_digest.to_vec(),
        signature: signature.to_vec(),
    }
}

/// Verify an [`OperatorAuthorization`] against `operator_vk`.
/// Returns the verified operator fingerprint on success. The
/// caller is responsible for: confirming `operator_vk` belongs
/// to a key in the receiver's `[operators]` set, recomputing the
/// `command_digest` from the actual command being run, and
/// checking the timestamp skew.
///
/// This helper exists for unit tests + experimental tooling; the
/// agent's hot path inlines the equivalent checks.
pub fn verify_operator_authorization(
    auth: &OperatorAuthorization,
    operator_vk: &VerifyingKey,
) -> Result<Fingerprint, &'static str> {
    if auth.operator_fp.len() != 32 {
        return Err("bad operator_fp length");
    }
    if auth.command_digest.len() != 32 {
        return Err("bad command_digest length");
    }
    if auth.signature.len() != SIGNATURE_LEN {
        return Err("bad signature length");
    }
    let mut fp_arr = [0u8; 32];
    fp_arr.copy_from_slice(&auth.operator_fp);
    let mut digest_arr = [0u8; 32];
    digest_arr.copy_from_slice(&auth.command_digest);
    let signing_input = OperatorAuthorization::signing_input(
        &fp_arr,
        auth.ts_unix_ms,
        &auth.request_id,
        &digest_arr,
    );
    let sig = Signature::from_slice(&auth.signature).map_err(|_| "bad signature length")?;
    Identity::verify(operator_vk, &signing_input, &sig)
        .map_err(|_| "signature verification failed")?;
    Ok(Fingerprint::from_bytes(fp_arr))
}

/// SHA-256 of a *normalised* `OperatorCommandBody`. Phase-9
/// final-1: the relay rewrites `SqlQuery.fanout` from `true` (the
/// operator's request) to `false` (the peer's view) for cycle
/// prevention; if we hashed the raw body the digest would change
/// at the relay hop and peer-side verification would fail.
///
/// Normalisation forces `fanout = false` and `peers = []` for
/// `Sql` bodies before encoding, so both the operator-side
/// signer and every verifier (relay + peer) compute the same
/// hash. `fanout` is fundamentally a dispatch instruction; it
/// doesn't change *what data the peer returns*, so excluding it
/// from the integrity binding is correct.
///
/// `YaraPush` normalises the same way, and additionally zeroes
/// `ttl`: every forwarding hop decrements it, so a digest that
/// covered it would break verification one hop out. What stays
/// bound is everything security-relevant — the rule id, the rule
/// bytes, and the scan targets — so a relay can neither swap the
/// rule nor redirect the scan.
pub fn command_body_digest(body: &OperatorCommandBody) -> [u8; 32] {
    let normalised = match body {
        OperatorCommandBody::Sql(q) => OperatorCommandBody::Sql(bowery_proto::SqlQuery {
            sql: q.sql.clone(),
            fanout: false,
            peers: Vec::new(),
        }),
        OperatorCommandBody::YaraPush(p) => OperatorCommandBody::YaraPush(bowery_proto::YaraPush {
            rule_id: p.rule_id.clone(),
            rules: p.rules.clone(),
            targets: p.targets.clone(),
            fanout: false,
            ttl: 0,
        }),
        // Same normalisation rationale as YaraPush: `fanout` and `ttl`
        // change on every hop, so excluding them is what lets a
        // forwarded command still match the operator's signed digest.
        OperatorCommandBody::RevokePush(p) => {
            OperatorCommandBody::RevokePush(bowery_proto::RevokePush {
                revocation: p.revocation.clone(),
                fanout: false,
                ttl: 0,
            })
        }
        // Same again. The silence bytes stay bound, which is what
        // matters: a relay may not swap which findings get suppressed,
        // and could not anyway — the payload carries its own operator
        // signature.
        OperatorCommandBody::SilencePush(p) => {
            OperatorCommandBody::SilencePush(bowery_proto::SilencePush {
                silence: p.silence.clone(),
                fanout: false,
                ttl: 0,
            })
        }
        OperatorCommandBody::ResponseControl(c) => {
            OperatorCommandBody::ResponseControl(bowery_proto::ResponseControl {
                op: c.op.clone(),
                target: c.target.clone(),
            })
        }
    };
    let wrapper = OperatorCommand {
        request_id: String::new(),
        timeout_ms: 0,
        forwarded_from_operator: Vec::new(),
        command: Some(normalised),
    };
    let bytes = wrapper.encode_to_vec();
    Sha256::digest(&bytes).into()
}

fn current_unix_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bowery_proto::SqlQuery;

    #[test]
    fn signed_authorization_round_trips() {
        let id = Identity::generate();
        let body = OperatorCommandBody::Sql(SqlQuery {
            sql: "SELECT 1".into(),
            fanout: true,
            peers: Vec::new(),
        });
        let auth = sign_operator_authorization(&id, "req-1", &body);
        let fp = verify_operator_authorization(&auth, &id.verifying_key()).expect("verify");
        assert_eq!(fp, id.fingerprint());
    }

    #[test]
    fn tampered_request_id_fails_verification() {
        let id = Identity::generate();
        let body = OperatorCommandBody::Sql(SqlQuery {
            sql: "SELECT 1".into(),
            fanout: false,
            peers: Vec::new(),
        });
        let mut auth = sign_operator_authorization(&id, "req-1", &body);
        auth.request_id = "req-2".into();
        assert!(verify_operator_authorization(&auth, &id.verifying_key()).is_err());
    }

    #[test]
    fn different_sql_strings_produce_different_digests() {
        // Caller-side digest check (the agent-side flow) catches
        // a relay swapping the SQL. Here we just confirm two
        // different SQL strings produce different digests.
        let body_a = OperatorCommandBody::Sql(SqlQuery {
            sql: "SELECT 1".into(),
            fanout: false,
            peers: Vec::new(),
        });
        let body_b = OperatorCommandBody::Sql(SqlQuery {
            sql: "SELECT 2".into(),
            fanout: false,
            peers: Vec::new(),
        });
        assert_ne!(command_body_digest(&body_a), command_body_digest(&body_b));
    }

    #[test]
    fn fanout_field_is_normalised_out_of_digest() {
        // The relay rewrites SqlQuery.fanout from true → false
        // when forwarding; the digest must NOT change across that
        // hop or peer-side verification fails.
        let body_a = OperatorCommandBody::Sql(SqlQuery {
            sql: "SELECT 1".into(),
            fanout: true,
            peers: Vec::new(),
        });
        let body_b = OperatorCommandBody::Sql(SqlQuery {
            sql: "SELECT 1".into(),
            fanout: false,
            peers: Vec::new(),
        });
        assert_eq!(command_body_digest(&body_a), command_body_digest(&body_b));
    }
}
