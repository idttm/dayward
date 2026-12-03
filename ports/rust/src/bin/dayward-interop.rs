//! Test-only JSON-lines adapter for `tools/interop/matrix.py`.
//!
//! One request per stdin line, one response per stdout line:
//! `{"ok":true,"data":<base64>}`, `{"ok":false,"error":<protocol reason>}` when this
//! port refuses the input, or `{"ok":false,"adapter_error":...}` when the request
//! itself is unusable (the matrix treats that as a harness failure, never a refusal).
//! Every security value the matrix relies on is computed here by this port's own
//! code: QR hash, mailbox, deposit binding hash, tags and their constant-time checks.
//! The keys arrive from the matrix and are synthetic; nothing here logs them.
//!
//! Wire 0.2 fields (the names every runtime shares, see `tools/interop/matrix.py`): `pq_seed`
//! and `kem_seed` (32-byte seeds) complete an identity for `seal`/`first_seal`;
//! `signing_pq_public` is the sender's ML-DSA-65 key for `open`; `pair_secret` keys
//! `seal`/`open` and the PairSecret legs of `tag`/`verify` (`ack`, `one_scan_claim`).
use base64::{engine::general_purpose::STANDARD, Engine};
use dayward::{
    crypto::{self, ConfirmationLeg, KeySource, PairIdentity, Transcript},
    one_scan::{Deposit, FirstContact, Invite, Reply, ReplyKind},
    pq::PairSecret,
    wire,
};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

/// A refusal by the protocol code, or a request the adapter cannot use.
enum Failure {
    Protocol(dayward::Error),
    Adapter(String),
}
impl From<dayward::Error> for Failure {
    fn from(e: dayward::Error) -> Self {
        Self::Protocol(e)
    }
}
type Out = Result<Vec<u8>, Failure>;

fn field<'a>(r: &'a Value, k: &str) -> Result<&'a str, Failure> {
    r.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| Failure::Adapter(format!("missing field {k}")))
}
fn bytes(r: &Value, k: &str) -> Result<Vec<u8>, Failure> {
    STANDARD
        .decode(field(r, k)?)
        .map_err(|_| Failure::Adapter(format!("field {k} is not base64")))
}
fn key(r: &Value, k: &str) -> Result<[u8; 32], Failure> {
    bytes(r, k)?
        .try_into()
        .map_err(|_| Failure::Adapter(format!("field {k} is not 32 bytes")))
}
fn pair_secret(r: &Value) -> Result<Option<PairSecret>, Failure> {
    match r.get("pair_secret") {
        None | Some(Value::Null) => Ok(None),
        Some(_) => Ok(Some(PairSecret::from_bytes(&bytes(r, "pair_secret")?)?)),
    }
}
fn identity(r: &Value) -> Result<PairIdentity, Failure> {
    Ok(PairIdentity::from_secrets(
        key(r, "signing")?,
        key(r, "private")?,
        key(r, "pq_seed")?,
        key(r, "kem_seed")?,
    ))
}
fn leg(name: &str) -> Result<ConfirmationLeg, Failure> {
    Ok(match name {
        "accept" => ConfirmationLeg::Accept,
        "ack" => ConfirmationLeg::Ack,
        "one_scan_deposit" => ConfirmationLeg::OneScanDeposit,
        "one_scan_claim" => ConfirmationLeg::OneScanClaim,
        "one_scan_decline" => ConfirmationLeg::OneScanDecline,
        "one_scan_receipt" => ConfirmationLeg::OneScanReceipt,
        "check_code" => ConfirmationLeg::CheckCode,
        other => return Err(Failure::Adapter(format!("unknown leg {other}"))),
    })
}

fn run(r: &Value) -> Out {
    match field(r, "op")? {
        "canonical" => {
            let payload = bytes(r, "payload")?;
            Ok(match field(r, "kind")? {
                "invite" => Invite::parse(&payload)?.canonical_bytes()?,
                "deposit" => Deposit::parse(&payload)?.canonical_bytes()?,
                "confirm" => Reply::parse(ReplyKind::Confirm, &payload)?.canonical_bytes()?,
                "decline" => Reply::parse(ReplyKind::Decline, &payload)?.canonical_bytes()?,
                "receipt" => Reply::parse(ReplyKind::LockReceipt, &payload)?.canonical_bytes()?,
                other => return Err(Failure::Adapter(format!("unknown kind {other}"))),
            })
        }
        op @ ("tag" | "verify") => {
            let t = Transcript {
                leg: leg(field(r, "leg")?)?,
                session_id: field(r, "session")?.into(),
                binding_hash: field(r, "hash")?.into(),
                initiator_did: field(r, "a_did")?.into(),
                initiator_agreement_key: bytes(r, "a_key")?,
                responder_did: field(r, "b_did")?.into(),
                responder_agreement_key: bytes(r, "b_key")?,
            };
            let secret = pair_secret(r)?;
            let (private, peer);
            let source = match secret.as_ref() {
                Some(secret) if t.leg.uses_pair_secret() => KeySource::PairSecret(secret),
                _ => {
                    private = key(r, "private")?;
                    peer = bytes(r, "peer")?;
                    KeySource::X25519 {
                        own_private: &private,
                        peer_agreement: &peer,
                    }
                }
            };
            if op == "verify" {
                // This port's own constant-time verification; refuses any mismatch.
                t.verify(source, &bytes(r, "tag")?)?;
                return Ok(Vec::new());
            }
            Ok(t.tag(source)?.to_vec())
        }
        // The raw QR bytes as this port's decoder retains them, hashed.
        "qr_hash" => Ok(Invite::parse_qr(field(r, "qr")?)?
            .payload_hash()?
            .into_bytes()),
        "mailbox" => Ok(Invite::parse(&bytes(r, "payload")?)?
            .mailbox_id()?
            .into_bytes()),
        "deposit_hash" => Ok(FirstContact::parse(&bytes(r, "payload")?)?
            .deposit_binding_hash()
            .into_bytes()),
        op @ ("seal" | "first_seal") => {
            let identity = identity(r)?;
            let peer = bytes(r, "peer")?;
            let (recipient, mailbox) = (field(r, "recipient")?, field(r, "mailbox")?);
            let payload = bytes(r, "payload")?;
            if op == "first_seal" {
                return Ok(
                    FirstContact::seal(&identity, recipient, &peer, mailbox, &payload)?
                        .canonical_bytes()?,
                );
            }
            let secret = pair_secret(r)?;
            let source = match secret.as_ref() {
                Some(secret) => KeySource::PairSecret(secret),
                None => KeySource::X25519 {
                    own_private: identity.agreement_secret(),
                    peer_agreement: &peer,
                },
            };
            let jws = crypto::seal_signed(&identity, recipient, source, mailbox, &payload)?;
            Ok(wire::canonical_json(&json!({ "jws": jws }))?)
        }
        "first_open" => {
            let contact = FirstContact::parse(&bytes(r, "payload")?)?;
            let (plaintext, _sender) = contact.open(
                &key(r, "private")?,
                field(r, "mailbox")?,
                field(r, "recipient")?,
            )?;
            Ok(plaintext)
        }
        "open" => {
            let wrapper = wire::parse_json(&bytes(r, "payload")?)?;
            let jws = wrapper
                .get("jws")
                .and_then(Value::as_str)
                .ok_or_else(|| dayward::Error("malformed_payload".into()))?;
            let secret = pair_secret(r)?;
            let (private, peer);
            let source = match secret.as_ref() {
                Some(secret) => KeySource::PairSecret(secret),
                None => {
                    private = key(r, "private")?;
                    peer = bytes(r, "peer")?;
                    KeySource::X25519 {
                        own_private: &private,
                        peer_agreement: &peer,
                    }
                }
            };
            Ok(crypto::open_signed(
                jws,
                &bytes(r, "signing_public")?,
                &bytes(r, "signing_pq_public")?,
                source,
                field(r, "mailbox")?,
                field(r, "recipient")?,
            )?)
        }
        other => Err(Failure::Adapter(format!("unknown operation {other}"))),
    }
}

fn main() {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let response = match serde_json::from_str::<Value>(&line) {
            Err(_) => json!({"ok": false, "adapter_error": "request is not JSON"}),
            Ok(request) => match run(&request) {
                Ok(data) => json!({"ok": true, "data": STANDARD.encode(data)}),
                Err(Failure::Protocol(e)) => json!({"ok": false, "error": e.0}),
                Err(Failure::Adapter(why)) => json!({"ok": false, "adapter_error": why}),
            },
        };
        if writeln!(stdout, "{response}")
            .and_then(|_| stdout.flush())
            .is_err()
        {
            break;
        }
    }
}
