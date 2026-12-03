/**
 * Every failure this library reports carries a stable machine code.
 *
 * The codes are deliberately the same strings the conformance vectors use in their
 * `reason` field, so a rejection can be scored against a vector without a translation
 * table. Treat them as API: renaming one breaks a consumer's error handling.
 */
export type DaywardErrorCode =
  | 'invalid_capability_hex_string' | 'invalid_scheme' | 'payload_too_large'
  | 'invalid_qr_payload_hash' | 'invalid_deposit_hash' | 'invalid_key_confirmation'
  | 'invalid_display_name' | 'invalid_agreement_key'
  // did:key decoding (PROTOCOL.md §3.3), in the order the checks run
  | 'missing_prefix'
  | 'invalid_multibase'
  | 'oversized_base58_payload'
  | 'invalid_base58'
  | 'invalid_multicodec'
  | 'invalid_key_length'
  | 'non_canonical_public_key'
  | 'small_order_public_key'
  // pairId (§4)
  | 'invalid_did'
  // JWS (§5)
  | 'wrong_part_count'
  | 'unexpected_padding'
  | 'malformed_base64'
  | 'invalid_header'
  | 'invalid_signature_length'
  | 'signature_verification_failed'
  // canonical wire encoding (§6) and message shapes (§8.2, MESSAGES.md §9–§10)
  | 'malformed_payload'
  | 'unknown_body_type'
  | 'unknown_intent'
  | 'unsupported_protocol_version'
  | 'invalid_sender_did'
  | 'invalid_recipient_did'
  | 'invalid_pair_id'
  | 'invalid_timestamp'
  // A CounterProposal's `round` decoded to a genuine integer (PROTOCOL.md §6.1 rule 10 — a
  // fractional-zero token like `3.0` counts) but failed the business rule that it be 1 or 2
  // (MESSAGES.md's two-rounds rule). Distinct from 'malformed_payload', which is what a token
  // that never decodes to an integer at all reports (a nonzero fraction, an overflow) — pinned
  // by wire_encoding.json's 'reject_round_fractional_zero_out_of_range' vs.
  // 'reject_round_nonzero_fractional_part'/'reject_round_overflows_integer_width'.
  | 'invalid_round'
  // UnpairNotice's body kind disagrees with body_type 'unpair_notice' — the two-discriminator
  // rule, MESSAGES.md §9.7. Pinned by name in Spec/vectors/wire_encoding.json's
  // 'reject_unpair_notice_kind_disagrees_with_body_type' and in MESSAGES.md §9.7 directly.
  // Deliberately neither
  // 'unknown_body_type' (body_type 'unpair_notice' IS known) nor 'malformed_payload' (nothing
  // about the payload is malformed).
  | 'unpair_kind_mismatch'
  // UnpairNotice's reason field, unrecognised. UNLIKE 'unpair_kind_mismatch' above, this
  // string is NOT pinned by a vector: MESSAGES.md §9.7 only says an unrecognised reason MUST be
  // rejected, not what to call the rejection.
  | 'invalid_reason'
  // The four ways an `ask` or a `tell` body can be refused (MESSAGES.md §9.8). FOUR STRINGS
  // FOR TWO BODIES, not eight: which body was refused is already stated by `body_type`, so
  // naming it again in the reason would be saying it twice. All four are pinned, by §9.8 and by
  // six cases in Spec/vectors/wire_encoding.json.
  //
  // `text` was empty, or became empty once leading/trailing scalars drawn from the protocol's
  // 26-scalar TRIM SET were removed. THE SET IS ENUMERATED, NOT NAMED (§9.8, and `TRIM_SET`
  // in src/internal/validate.ts): it is NOT `String.prototype.trim()` and NOT Unicode
  // `White_Space=Yes`. ONE reason string covers all 26 — which scalar emptied the value is
  // not something a peer can act on differently.
  | 'thread_text_empty'
  // `text` carried an ASCII control character (< 0x20 or 0x7F) anywhere in the UNTRIMMED
  // value. DISTINCT from 'thread_text_empty' and reported in preference to it — see
  // `checkedThreadText` in src/internal/validate.ts for the ordering rule, which is the
  // reverse of `checkedText`'s and is normative precisely because "\t\n" fails both checks.
  | 'thread_text_control_character'
  // `text` exceeded its body's Unicode-scalar cap: 2000 for `ask`, 4000 for `tell`. The two
  // caps are deliberately asymmetric and MUST NOT be collapsed to one number.
  | 'thread_text_too_long'
  // `ask.expires_at` was present and outside 2026-01-01Z … 2100-01-01Z inclusive. A
  // PLAUSIBILITY check against a fixed absolute window, never a freshness check against a
  // clock: an expires_at that has merely passed is VALID and the ask is simply expired.
  | 'thread_expires_at_out_of_range'
  // envelope (§7)
  | 'pair_id_mismatch'
  | 'recipient_mismatch'
  | 'sender_binding_mismatch'
  | 'aead_authentication_failed'
  // agreement keys (§3.5) and key confirmation (§8.5)
  | 'malformed_agreement_key'
  | 'non_canonical_agreement_key'
  | 'degenerate_agreement_key'
  | 'invalid_session_id'
  | 'invalid_request_hash'
  | 'tag_mismatch'
  // link carriage (TRANSPORT.md §14)
  | 'wrong_scheme'
  | 'wrong_host'
  | 'unsupported_path'
  | 'missing_context_id'
  | 'invalid_context_id'
  | 'missing_fragment'
  | 'invalid_fragment_payload'
  | 'payload_too_large'
  // A bad signature, a wrong JWS purpose and a PoP signer mismatch are ONE code: the only
  // correct response to any of them is to reject the link. The vectors' `rejected_at` for the
  // purpose case is 'jws_purpose_check': that names the GATE, not the caller-facing value.
  | 'proof_of_possession_failed'
  | 'context_id_mismatch'
  // The signed session_id and the path segment differ (PROTOCOL.md §8.4).
  | 'session_mismatch'
  | 'invalid_link'
  // A connect link over 1536 UTF-8 bytes (TRANSPORT.md §14.4): a builder MUST refuse it, a parser
  // SHOULD (§14.3 step 5).
  | 'link_too_long'
  // Freshness (PROTOCOL.md §8.7, §8.11): connect legs 1–2, and a one-scan invite past its deadline.
  | 'expired'
  | 'sent_in_future'
  // relay binding (TRANSPORT.md §13)
  | 'bad_pair_id'
  | 'bad_message_id'
  | 'body_too_large'
  | 'insecure_relay_url'
  // The exchange with the relay failed before a complete response: connect, TLS, a refused
  // redirect, a reset, a body cut off. Retryable.
  | 'transport_failed'
  // The exchange did not finish before its deadline. Retryable.
  | 'response_timeout'
  // A 2xx body is longer than `maxResponseBytes`. `list` and `drain` ask for a smaller page first.
  | 'response_too_large'
  // ---- wire 0.2 (Dayward 0.7, hybrid post-quantum) ----
  // A Dayward 0.6 JWS header literal (PROTOCOL.md §5.2) or a 0.6 one-scan QR (TRANSPORT.md
  // §13.10.2). A refusal, never a fallback: "the other phone must update".
  | 'legacy_protocol'
  // A key of the wrong type was handed to a purpose (an Ed25519 key for a composite purpose, or
  // the reverse). A programming error, never a wire condition.
  | 'algorithm_not_allowed_for_purpose'
  // §3.6: post-quantum values of the wrong length, refused at decode.
  | 'invalid_pq_signing_key'
  | 'invalid_kem_public_key'
  | 'invalid_kem_ciphertext'
  | 'invalid_pq_signing_key_commitment'
  // SHA-256 of a presented ML-DSA-65 key is not the commitment made earlier (leg 1, the QR).
  | 'pq_signing_key_commitment_mismatch'
  // A one-scan wrapper carries an ML-DSA-65 key other than the pinned one, or the shower's
  // deposit names another key than its wrapper (TRANSPORT.md §13.10.3).
  | 'pinned_pq_signing_key_mismatch'
  // §13.10.3: a one-scan wrapper's `sender_agreement_public_key` is not the signed key it must
  // equal (the QR's, the pinned one, or the deposit's own).
  | 'sender_agreement_key_mismatch'
  // §13.10.3: the deposit's `responder_did` is not the DID that signed its envelope.
  | 'responder_did_mismatch'
  // §13.10.3: the deposit's `qr_payload_hash` is not the hash of the QR this device showed.
  | 'qr_payload_hash_mismatch'
  // §13.10.3: a receipt's, confirm's or decline's deposit hash is not the one this device holds.
  | 'deposit_hash_mismatch'
  // §8.11: the `.oneScanReceipt` tag does not verify (every other leg reports 'tag_mismatch').
  | 'key_confirmation_mismatch'
  // §8.9: the X-Wing shared secret is not 32 bytes, or decapsulation failed.
  | 'decapsulation_failed'
  // A PairSecret, or a value claimed to be one, that is not exactly 32 bytes.
  | 'invalid_pair_secret_length'
  // A stored PairSecret of 32 zero bytes (§8.9; key_confirmation.json reject_pair_secret_all_zero).
  | 'degenerate_pair_secret'
  // §8.5.2: a leg keyed one way was given the other key source.
  | 'leg_requires_pair_secret'
  | 'leg_requires_agreement_keys'
  // The ack's `accept_hash` is not 64 lowercase hex (key_confirmation.json).
  | 'invalid_accept_hash'
  // §8.10: the connect PQ carriers.
  | 'invalid_pq_carrier_capability'
  | 'invalid_pq_carrier_hash'
  | 'carrier_missing'
  | 'carrier_too_large'
  | 'carrier_hash_mismatch'
  | 'carrier_signer_mismatch'
  | 'carrier_binding_mismatch'
  // §8.6: the connect flow's cheap gates.
  | 'request_hash_mismatch'
  | 'accept_hash_mismatch'
  | 'peer_mismatch';

/** The only error type this library throws for protocol-level failures. */
export class DaywardError extends Error {
  readonly code: DaywardErrorCode;

  constructor(code: DaywardErrorCode, message?: string) {
    super(message === undefined ? code : `${code}: ${message}`);
    this.name = 'DaywardError';
    this.code = code;
  }
}

export function fail(code: DaywardErrorCode, message?: string): never {
  throw new DaywardError(code, message);
}

export function isDaywardError(e: unknown): e is DaywardError {
  return e instanceof DaywardError;
}
