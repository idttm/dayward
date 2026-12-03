//! Receiver-side state rules and a transactional persistence seam.
//!
//! There is deliberately no production in-memory store. Implementations MUST
//! atomically commit/rollback every transaction, durably store inbox + dedupe +
//! cursor + outbox, and execute outbox actions idempotently after commit. A
//! process crash must not turn a retried message into a repeated calendar effect.
//! The outbox executor MUST revalidate local human approval and fresh free/busy
//! immediately before the real calendar effect; the enqueue-time `LocalGate` check
//! is not sufficient if execution is delayed. Use the remote calendar's idempotency
//! and conditional-write mechanism, and record completion durably. No Rust type
//! can make an external calendar transaction atomic with a local database.
use crate::{crypto, messages, Error, Result};
use serde_json::Value;

fn err(s: &str) -> Error {
    Error(s.into())
}

/// A message whose envelope was authenticated for an independently selected pair.
/// Keeping fields private prevents callers from modifying the authenticated body.
pub struct AuthenticatedMessage {
    pair: String,
    value: Value,
}
impl AuthenticatedMessage {
    pub fn open(
        compact: &str,
        session: &crate::connect::Session,
        identity: &crypto::PairIdentity,
    ) -> Result<Self> {
        let pair = session.active_pair_id()?;
        if identity.did()? != session.own_did()
            || identity.agreement_public().as_slice() != session.own_agreement_key()
        {
            return Err(err("session_identity_mismatch"));
        }
        let peer_did = session
            .peer_did()
            .ok_or_else(|| err("missing_peer_identity"))?;
        let peer_signing = crypto::did_decode(peer_did)?;
        let peer_pq = session
            .peer_pq_signing_key()
            .ok_or_else(|| err("missing_peer_identity"))?;
        let secret = session.pair_secret()?;
        let bytes = crypto::open_signed(
            compact,
            &peer_signing,
            peer_pq,
            crypto::KeySource::PairSecret(&secret),
            pair,
            session.own_did(),
        )?;
        Ok(Self {
            pair: pair.into(),
            value: messages::decode("protocol_message", &bytes)?,
        })
    }
    /// Open traffic using the one-scan flow's opaque, durably activated capability.
    pub fn open_one_scan(
        compact: &str,
        pair: &crate::one_scan::ActivePair,
        identity: &crypto::PairIdentity,
    ) -> Result<Self> {
        if identity.did()? != pair.own_did() || identity.agreement_public() != *pair.own_agreement()
        {
            return Err(err("session_identity_mismatch"));
        }
        let peer_signing = crypto::did_decode(pair.peer_did())?;
        let bytes = crypto::open_signed(
            compact,
            &peer_signing,
            pair.peer_pq_signing_key(),
            crypto::KeySource::PairSecret(pair.pair_secret()),
            pair.pair_id(),
            pair.own_did(),
        )?;
        Ok(Self {
            pair: pair.pair_id().into(),
            value: messages::decode("protocol_message", &bytes)?,
        })
    }
    pub fn pair(&self) -> &str {
        &self.pair
    }
    pub fn as_value(&self) -> &Value {
        &self.value
    }
}

/// Operative revision. Persist this keyed by BOTH pair and context. Send-side
/// writes MUST set received_message_id=None; otherwise reflected traffic can
/// impersonate an idempotent receiver-side replay.
#[derive(Clone, Debug, PartialEq)]
pub struct Revision {
    pub proposal_id: String,
    pub slots: Vec<Value>,
    pub round: u8,
    pub received_message_id: Option<String>,
    pub local_confirmed: bool,
    pub terminal: bool,
}
#[derive(Clone, Debug, PartialEq)]
pub enum OutboxAction {
    Finalize {
        proposal_id: String,
        slot: Value,
        nonce: String,
    },
    Unpair,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveOutcome {
    Accepted,
    Duplicate,
    ExactCounterReplay,
}

/// All methods operate in the same transaction. Failure of any operation MUST
/// roll back all prior operations; cursors may never advance independently of
/// committed inbox/dedupe state. Namespace message IDs as protocol IDs in stores
/// that also persist transport-level rejected IDs.
pub trait Transaction {
    fn pair_is_active(&mut self, pair: &str) -> Result<bool>;
    fn has_seen(&mut self, pair: &str, message: &str) -> Result<bool>;
    fn revision(&mut self, pair: &str, context: &str) -> Result<Option<Revision>>;
    fn save_revision(&mut self, pair: &str, context: &str, revision: &Revision) -> Result<()>;
    fn nonce_seen(&mut self, pair: &str, context: &str, nonce: &str) -> Result<bool>;
    fn record_nonce(&mut self, pair: &str, context: &str, nonce: &str) -> Result<()>;
    fn enqueue(
        &mut self,
        pair: &str,
        context: &str,
        message: &str,
        action: &OutboxAction,
    ) -> Result<()>;
    /// Atomically records the protocol seen-key and inbox message; implementations
    /// may also advance a separately prevalidated relay cursor in this transaction.
    fn record_received(&mut self, pair: &str, message: &str, value: &Value) -> Result<()>;
}
/// Provide serializable isolation (or equivalent per-pair/context serialization)
/// and rollback on Err. Do not invoke application side effects from transaction.
pub trait DurableStore {
    fn transaction<T, F>(&mut self, f: F) -> Result<T>
    where
        F: FnOnce(&mut dyn Transaction) -> Result<T>;
}
/// Application-owned affirmative-human and live-calendar guard. It MUST reject
/// absent/stale/revoked human approval and bind approval to this exact revision,
/// slot and nonce. check_finalize MUST recheck free/busy at each call, not cache
/// an old availability result. These methods authorize; they MUST NOT perform
/// the irreversible effect (which goes into the durable outbox).
pub trait LocalGate {
    fn check_finalize(
        &mut self,
        pair: &str,
        context: &str,
        proposal: &str,
        slot: &Value,
        nonce: &str,
    ) -> Result<()>;
    fn check_unpair(&mut self, pair: &str) -> Result<()>;
}

/// Receive authenticated traffic only. Neither peer claims nor a received
/// `finalized` outcome substitute for local affirmative human approval.
pub fn receive<S: DurableStore, G: LocalGate>(
    store: &mut S,
    gate: &mut G,
    message: &AuthenticatedMessage,
) -> Result<ReceiveOutcome> {
    let pair = message.pair();
    let v = message.as_value();
    let header = &v["header"];
    let context = header["context_id"]
        .as_str()
        .ok_or_else(|| err("malformed_payload"))?;
    let id = header["message_id"]
        .as_str()
        .ok_or_else(|| err("malformed_payload"))?;
    let kind = v["body_type"]
        .as_str()
        .ok_or_else(|| err("malformed_payload"))?;
    let body = &v["body"];
    store.transaction(|tx| {
        if !tx.pair_is_active(pair)? {
            return Err(err("pair_not_active"));
        }
        if tx.has_seen(pair, id)? {
            return Ok(ReceiveOutcome::Duplicate);
        }
        match kind {
            "proposal" => {
                if tx.revision(pair, context)?.is_some() {
                    return Err(err("proposal_already_open"));
                }
                let r = revision_from(body, 0, Some(id.to_owned()));
                tx.save_revision(pair, context, &r)?;
            }
            "counter" => {
                let r = tx
                    .revision(pair, context)?
                    .ok_or_else(|| err("missing_proposal_record"))?;
                if r.terminal {
                    return Err(err("negotiation_terminal"));
                }
                let next = body["round"].as_u64().ok_or_else(|| err("invalid_round"))? as u8;
                let proposal = body["proposal_id"]
                    .as_str()
                    .ok_or_else(|| err("invalid_proposal_id"))?;
                let slots = body["slots"]
                    .as_array()
                    .ok_or_else(|| err("invalid_slots"))?;
                if next == r.round
                    && r.received_message_id.as_deref() == Some(id)
                    && proposal == r.proposal_id
                    && equivalent_slots(slots, &r.slots)
                {
                    // No record/inbox/seen write: this is the precisely specified no-write replay.
                    return Ok(ReceiveOutcome::ExactCounterReplay);
                }
                if next
                    != r.round
                        .checked_add(1)
                        .ok_or_else(|| err("invalid_round_sequence"))?
                    || next > 2
                {
                    return Err(err("invalid_round_sequence"));
                }
                tx.save_revision(
                    pair,
                    context,
                    &revision_from(body, next, Some(id.to_owned())),
                )?;
            }
            "finalize" => {
                let mut r = tx
                    .revision(pair, context)?
                    .ok_or_else(|| err("missing_proposal_record"))?;
                if r.terminal {
                    return Err(err("negotiation_terminal"));
                }
                let proposal = body["proposal_id"]
                    .as_str()
                    .ok_or_else(|| err("invalid_proposal_id"))?;
                if proposal != r.proposal_id {
                    return Err(err("stale_proposal_revision"));
                }
                let slot = &body["slot"];
                if !r.slots.contains(slot) {
                    return Err(err("unoffered_slot"));
                }
                let nonce = body["nonce"].as_str().ok_or_else(|| err("invalid_nonce"))?;
                if tx.nonce_seen(pair, context, nonce)? {
                    return Err(err("finalize_nonce_reused"));
                }
                // This authoritative gate cannot be replaced by a persisted bool or a peer claim.
                gate.check_finalize(pair, context, proposal, slot, nonce)?;
                tx.record_nonce(pair, context, nonce)?;
                r.local_confirmed = true;
                r.terminal = true;
                tx.save_revision(pair, context, &r)?;
                tx.enqueue(
                    pair,
                    context,
                    id,
                    &OutboxAction::Finalize {
                        proposal_id: proposal.into(),
                        slot: slot.clone(),
                        nonce: nonce.into(),
                    },
                )?;
            }
            "unpair_notice" => {
                messages::verify_unpair_notice(body, pair)?;
                gate.check_unpair(pair)?;
                tx.enqueue(pair, context, id, &OutboxAction::Unpair)?;
            }
            "outcome" => {
                // A peer's 'finalized' is informational, never a calendar-commit authority.
                if body["outcome"] != "finalized" {
                    let mut r = tx
                        .revision(pair, context)?
                        .ok_or_else(|| err("missing_proposal_record"))?;
                    if r.terminal {
                        return Err(err("negotiation_terminal"));
                    }
                    r.terminal = true;
                    tx.save_revision(pair, context, &r)?;
                }
            }
            "connect_request" | "connect_accept" => {
                return Err(err("connect_not_allowed_on_relay"))
            }
            "ask" | "tell" => {}
            _ => return Err(err("unknown_body_type")),
        }
        tx.record_received(pair, id, v)?;
        Ok(ReceiveOutcome::Accepted)
    })
}
fn equivalent_slots(a: &[Value], b: &[Value]) -> bool {
    a.len() == b.len() && a.iter().all(|s| b.contains(s))
}
fn revision_from(body: &Value, round: u8, message: Option<String>) -> Revision {
    Revision {
        proposal_id: body["proposal_id"].as_str().unwrap_or("").into(),
        slots: body["slots"].as_array().cloned().unwrap_or_default(),
        round,
        received_message_id: message,
        local_confirmed: false,
        terminal: false,
    }
}
/// Persist a locally sent opening/counter after its artifacts are durable. The
/// prior local approval never carries into a revised offer.
pub fn record_sent<S: DurableStore>(
    store: &mut S,
    pair: &str,
    context: &str,
    kind: &str,
    body: &Value,
) -> Result<()> {
    if !["proposal", "counter"].contains(&kind) {
        return Err(err("invalid_sent_revision"));
    }
    let body = messages::normalize(kind, body)?;
    let round = if kind == "proposal" {
        0
    } else {
        body["round"].as_u64().unwrap_or(0) as u8
    };
    store.transaction(|tx| {
        if !tx.pair_is_active(pair)? {
            return Err(err("pair_not_active"));
        }
        let old = tx.revision(pair, context)?;
        match (kind, old) {
            ("proposal", None) => {}
            ("counter", Some(r)) if !r.terminal && r.round.checked_add(1) == Some(round) => {}
            _ => return Err(err("invalid_round_sequence")),
        }
        tx.save_revision(pair, context, &revision_from(&body, round, None))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};
    #[derive(Clone, Default)]
    struct Memory {
        active: bool,
        seen: HashSet<(String, String)>,
        revisions: HashMap<(String, String), Revision>,
        nonces: HashSet<(String, String, String)>,
        outbox: Vec<OutboxAction>,
        received: usize,
        fail_commit: bool,
    }
    impl Transaction for Memory {
        fn pair_is_active(&mut self, _: &str) -> Result<bool> {
            Ok(self.active)
        }
        fn has_seen(&mut self, p: &str, m: &str) -> Result<bool> {
            Ok(self.seen.contains(&(p.into(), m.into())))
        }
        fn revision(&mut self, p: &str, c: &str) -> Result<Option<Revision>> {
            Ok(self.revisions.get(&(p.into(), c.into())).cloned())
        }
        fn save_revision(&mut self, p: &str, c: &str, r: &Revision) -> Result<()> {
            self.revisions.insert((p.into(), c.into()), r.clone());
            Ok(())
        }
        fn nonce_seen(&mut self, p: &str, c: &str, n: &str) -> Result<bool> {
            Ok(self.nonces.contains(&(p.into(), c.into(), n.into())))
        }
        fn record_nonce(&mut self, p: &str, c: &str, n: &str) -> Result<()> {
            self.nonces.insert((p.into(), c.into(), n.into()));
            Ok(())
        }
        fn enqueue(&mut self, _: &str, _: &str, _: &str, a: &OutboxAction) -> Result<()> {
            self.outbox.push(a.clone());
            Ok(())
        }
        fn record_received(&mut self, p: &str, m: &str, _: &Value) -> Result<()> {
            self.seen.insert((p.into(), m.into()));
            self.received += 1;
            Ok(())
        }
    }
    impl DurableStore for Memory {
        fn transaction<T, F>(&mut self, f: F) -> Result<T>
        where
            F: FnOnce(&mut dyn Transaction) -> Result<T>,
        {
            let mut candidate = self.clone();
            let result = f(&mut candidate)?;
            if self.fail_commit {
                return Err(err("store_unavailable"));
            }
            *self = candidate;
            Ok(result)
        }
    }
    struct Gate {
        allow: bool,
        calls: usize,
    }
    impl LocalGate for Gate {
        fn check_finalize(&mut self, _: &str, _: &str, _: &str, _: &Value, _: &str) -> Result<()> {
            self.calls += 1;
            if self.allow {
                Ok(())
            } else {
                Err(err("human_or_availability_denied"))
            }
        }
        fn check_unpair(&mut self, _: &str) -> Result<()> {
            if self.allow {
                Ok(())
            } else {
                Err(err("human_denied"))
            }
        }
    }
    fn slot() -> Value {
        serde_json::json!({"start":"2026-08-01T00:00:00Z","end":"2026-08-01T01:00:00Z"})
    }
    fn proposal(id: &str) -> Value {
        serde_json::json!({"proposal_id":id,"title":"Meet","slots":[slot()]})
    }
    fn msg(pair: &str, id: &str, kind: &str, body: Value) -> AuthenticatedMessage {
        let value = serde_json::json!({"header":{"protocol_version":"0.2","context_id":"context","message_id":id,"sent_at":"2026-08-01T00:00:00Z"},"intent":"meet.invite.v1","body_type":kind,"body":body});
        AuthenticatedMessage {
            pair: pair.into(),
            value: messages::normalize("protocol_message", &value).unwrap(),
        }
    }
    #[test]
    fn counter_sequence_exact_replay_and_outbound_reflection() {
        let mut db = Memory {
            active: true,
            ..Default::default()
        };
        let mut gate = Gate {
            allow: true,
            calls: 0,
        };
        record_sent(&mut db, "pair", "context", "proposal", &proposal("p0")).unwrap();
        let mut b = proposal("p1");
        b["round"] = 1.into();
        let m = msg("pair", "counter1", "counter", b.clone());
        assert_eq!(
            receive(&mut db, &mut gate, &m).unwrap(),
            ReceiveOutcome::Accepted
        );
        assert_eq!(
            receive(&mut db, &mut gate, &m).unwrap(),
            ReceiveOutcome::Duplicate
        );
        db.seen.clear();
        let before = db.received;
        assert_eq!(
            receive(&mut db, &mut gate, &m).unwrap(),
            ReceiveOutcome::ExactCounterReplay
        );
        assert_eq!(db.received, before);
        assert!(receive(&mut db, &mut gate, &msg("pair", "different", "counter", b)).is_err());
        let mut b2 = proposal("p2");
        b2["round"] = 2.into();
        record_sent(&mut db, "pair", "context", "counter", &b2).unwrap();
        assert!(receive(
            &mut db,
            &mut gate,
            &msg("pair", "own-reflection", "counter", b2)
        )
        .is_err());
    }
    #[test]
    fn finalize_requires_record_binding_human_fresh_freebusy_unique_nonce_and_atomic_commit() {
        let mut db = Memory {
            active: true,
            ..Default::default()
        };
        let mut gate = Gate {
            allow: true,
            calls: 0,
        };
        let body = serde_json::json!({"proposal_id":"p0","slot":slot(),"nonce":"00000000000000000000000000000000"});
        let m = msg("pair", "f1", "finalize", body.clone());
        assert_eq!(
            receive(&mut db, &mut gate, &m).unwrap_err().0,
            "missing_proposal_record"
        );
        record_sent(&mut db, "pair", "context", "proposal", &proposal("p0")).unwrap();
        let mut bad = body.clone();
        bad["proposal_id"] = "old".into();
        assert_eq!(
            receive(&mut db, &mut gate, &msg("pair", "bad", "finalize", bad))
                .unwrap_err()
                .0,
            "stale_proposal_revision"
        );
        let mut unoffered = body.clone();
        unoffered["slot"]["end"] = "2026-08-01T02:00:00Z".into();
        assert_eq!(
            receive(
                &mut db,
                &mut gate,
                &msg("pair", "slot-bad", "finalize", unoffered)
            )
            .unwrap_err()
            .0,
            "unoffered_slot"
        );
        db.nonces.insert((
            "pair".into(),
            "context".into(),
            "00000000000000000000000000000000".into(),
        ));
        assert_eq!(
            receive(&mut db, &mut gate, &m).unwrap_err().0,
            "finalize_nonce_reused"
        );
        db.nonces.clear();
        gate.allow = false;
        assert!(receive(&mut db, &mut gate, &m).is_err());
        assert!(db.nonces.is_empty());
        assert!(db.outbox.is_empty());
        gate.allow = true;
        db.fail_commit = true;
        assert!(receive(&mut db, &mut gate, &m).is_err());
        assert!(db.nonces.is_empty());
        assert!(db.outbox.is_empty());
        assert_eq!(db.received, 0);
        db.fail_commit = false;
        receive(&mut db, &mut gate, &m).unwrap();
        assert_eq!(db.outbox.len(), 1);
        assert_eq!(gate.calls, 3);
        assert_eq!(
            receive(&mut db, &mut gate, &m).unwrap(),
            ReceiveOutcome::Duplicate
        );
        assert_eq!(db.outbox.len(), 1);
        assert_eq!(gate.calls, 3);
    }
    #[test]
    fn pairs_namespace_dedupe_and_inactive_refusal() {
        let mut db = Memory {
            active: true,
            ..Default::default()
        };
        let mut gate = Gate {
            allow: true,
            calls: 0,
        };
        receive(
            &mut db,
            &mut gate,
            &msg("a", "same", "proposal", proposal("p")),
        )
        .unwrap();
        receive(
            &mut db,
            &mut gate,
            &msg("b", "same", "proposal", proposal("p")),
        )
        .unwrap();
        assert_eq!(db.received, 2);
        db.active = false;
        assert_eq!(
            receive(
                &mut db,
                &mut gate,
                &msg("c", "same", "proposal", proposal("p"))
            )
            .unwrap_err()
            .0,
            "pair_not_active"
        );
    }
}
