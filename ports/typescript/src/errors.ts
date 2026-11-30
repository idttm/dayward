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
  | 'link_expired'
  | 'link_from_the_future'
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
  | 'response_too_large';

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
