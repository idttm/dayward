/**
 * Dayward protocol, wire 0.2 (Dayward 0.7, hybrid post-quantum) — TypeScript.
 *
 * Two people each run an agent. The agents exchange structured scheduling proposals on their
 * humans' behalf, so the humans can look at a finished proposal and say yes or no. The agents
 * never commit anything: EVERY COMMITMENT IS GATED ON A HUMAN ACTION ON BOTH SIDES.
 *
 * What this library gives you (L1 and the wire model):
 *   - `did:key` identity with full Ed25519 point validation, plus the ML-DSA-65 and X-Wing keys
 *   - `pairId` derivation, the hybrid PairSecret, and the pair's secret long-term mailbox address
 *   - compact JWS under seven pinned purposes (composite `DW-MLDSA65-Ed25519-v1`, and EdDSA for
 *     the three connect link legs), with 0.6 headers refused as `legacy_protocol`
 *   - the canonical wire encoding every signature is taken over
 *   - the sealed, signed envelope (PairSecret-keyed; X25519 bootstrap for one-scan first contact)
 *   - key confirmation (`rdv-kc-v1` and the PairSecret-keyed `dayward/kc/v2`)
 *   - the connect flow with its PQ carriers, and one-scan pairing primitives
 *   - link build/parse
 *   - the HTTPS mailbox relay client
 *
 * What it deliberately does NOT give you, because they are your application's:
 *   - dedupe on `(pair_id, header.message_id)` — MANDATORY, and nothing here does it for you
 *   - the counter-round record, the finalize→proposal binding, the finalize nonce seen-set
 *   - a fresh free/busy recheck before honouring a finalize
 *   - human confirmation before any irreversible effect
 *   - persistence, calendars, notifications, approval UI
 *
 * And what this does not defend, so you do not assume otherwise: no forward secrecy, no
 * bootstrap-trust / first-contact MITM defence, no metadata privacy from the relay, no replay
 * protection at the envelope layer, no key rotation or revocation on the wire, no groups.
 */

export {
  DaywardError,
  isDaywardError,
  type DaywardErrorCode,
} from './errors.ts';

export {
  Ed25519PrivateKey,
  Ed25519PublicKey,
  X25519PrivateKey,
  X25519PublicKey,
  assertNonZeroSharedSecret,
  SMALL_ORDER_ED25519_KEYS,
  type Did,
} from './keys.ts';

export {
  derivePairId,
  derivePairIdChecked,
  isPairId,
  redactPairId,
  type PairId,
} from './pair-id.ts';

export {
  MAILBOX_ADDRESS_INFO_PREFIX,
  deriveMailboxAddress,
  mailboxAddressFromPairSecretBytes,
} from './mailbox-address.ts';

export {
  COMPOSITE_LABEL,
  COMPOSITE_SIGNATURE_BYTES,
  MLDSA65_PUBLIC_KEY_BYTES,
  MLDSA65_SIGNATURE_BYTES,
  XWING_CIPHERTEXT_BYTES,
  XWING_PUBLIC_KEY_BYTES,
  CompositeSigningKey,
  CompositeVerifyingKey,
  MlDsa65PrivateKey,
  PairIdentity,
  XWingPrivateKey,
  checkedKemPublicKey,
  compositeMessage,
  mlDsa65Verify,
  pqSigningKeyCommitment,
  requireCommittedPqSigningKey,
  xwingCiphertextHasLowOrderX25519Part,
  xwingEncapsulate,
  xwingPublicKeyPassesModulusCheck,
  type PairIdentitySeeds,
} from './pq.ts';

export {
  CONNECT_PAIR_SECRET_TRANSCRIPT_LABEL,
  PAIR_SECRET_HKDF_SALT,
  PAIR_SECRET_TRANSCRIPT_LABEL,
  PairSecret,
  decapsulatePairSecret,
  derivePairSecret,
  derivePairSecretFromParts,
  encapsulatePairSecret,
  pairSecretHkdfInfo,
  pairSecretTranscript,
  type ConnectCarrierBinding,
  type PairSecretParties,
} from './pair-secret.ts';

export {
  completeConnectAsResponder,
  fetchConnectCarrierCandidates,
  makeConnectAccept,
  makeConnectAck,
  makeConnectRequest,
  postConnectCarrier,
  type CarrierRelay,
  type ConnectEstablishedPair,
  type ConnectLegMessage,
  type ConnectOutgoingAccept,
  type ConnectOutgoingAck,
  type ConnectPeer,
  type OutgoingCarrier,
} from './connect-flow.ts';

export {
  COMPOSITE_ALGORITHM,
  LEGACY_PROTECTED_HEADERS,
  PINNED_PROTECTED_HEADERS,
  isCompositePurpose,
  type JwsSigningKey,
  type JwsVerifyingKey,
  compactJwsHash,
  peekPayloadUnverified,
  signCompact,
  verifyCompact,
  type JwsPurpose,
} from './jws.ts';

export {
  Instant,
  ASK_TEXT_MAX_SCALARS,
  BODY_TYPES,
  INTENTS,
  PROTOCOL_VERSION,
  TELL_TEXT_MAX_SCALARS,
  THREAD_EXPIRES_AT_RANGE,
  UNPAIR_NOTICE_KIND,
  decodeBody,
  decodeMessageHeader,
  decodeProtocolMessage,
  decodeTimeSlot,
  encodeBody,
  encodeMessageHeader,
  encodeProtocolMessage,
  encodeTimeSlot,
  makeAsk,
  makeProposal,
  makeTell,
  makeTimeSlot,
  protocolMessageBytes,
  type Ask,
  type CounterProposal,
  type FinalizeBody,
  type Intent,
  type MessageBody,
  type MessageHeader,
  type NegotiationOutcome,
  type Proposal,
  type ProtocolMessage,
  type Tell,
  type TimeSlot,
  type UnpairNotice,
  type UnpairReason,
} from './wire.ts';

export {
  MAX_CARRIER_BYTES,
  PQ_CARRIER_CAPABILITY_BYTES,
  PQ_CARRIER_HASH_BYTES,
  carrierHash,
  carrierMailbox,
  carrierMessageId,
  decodeConnectAcceptCarrier,
  decodeConnectAckCarrier,
  encodeConnectAcceptCarrier,
  encodeConnectAckCarrier,
  selectCarrier,
  signConnectAcceptCarrier,
  signConnectAckCarrier,
  verifyConnectAcceptCarrier,
  verifyConnectAckCarrier,
  type ConnectAcceptCarrier,
  type ConnectAckCarrier,
  decodeConnectAccept,
  decodeConnectAck,
  decodeConnectRequest,
  decodeSignedLeg,
  encodeConnectAccept,
  encodeConnectAck,
  encodeConnectRequest,
  signConnectAccept,
  signConnectAck,
  signConnectRequest,
  signedLegJson,
  validateDisplayName,
  validateSessionId,
  verifyConnectAccept,
  verifyConnectAck,
  verifyConnectRequest,
  type ConnectAccept,
  type ConnectAck,
  type ConnectRequest,
  type SignedLeg,
} from './connect.ts';

export {
  ENVELOPE_HKDF_SALT,
  ENVELOPE_KEY_LABEL_V2,
  derivePairMessageKey,
  openBootstrapSealed,
  openBootstrapSigned,
  sealBootstrap,
  type OpenBootstrapParams,
  type OpenBootstrapSignedParams,
  type SealBootstrapParams,
  decodeSealedEnvelope,
  decodeSignedEnvelope,
  deriveMessageKey,
  encodeSealedEnvelope,
  encodeSignedEnvelope,
  envelopeAad,
  openSealed,
  openSigned,
  seal,
  type OpenParams,
  type OpenSignedParams,
  type SealParams,
  type SealedEnvelope,
} from './envelope.ts';

export {
  CONFIRMATION_HKDF_SALT,
  LABEL_ACCEPT,
  LABEL_ACK,
  buildTranscript,
  computeTag,
  confirmationHkdfInfo,
  confirmationKey,
  confirmationKeyFor,
  legLabel,
  legUsesPairSecret,
  pairSecretConfirmationHkdfInfo,
  pairSecretConfirmationKey,
  type AgreementKeySource,
  type ConfirmationKeySource,
  type PairSecretKeySource,
  roleKeyedInputs,
  verifyTag,
  type ConfirmationInputs,
  type ConnectLeg,
  type ConnectRole,
  type PartyIdentity,
  type TranscriptIdentities,
} from './key-confirmation.ts';

export {
  CONNECT_PATH_PREFIXES,
  DEFAULT_FRESHNESS,
  DEFAULT_LINK_CONFIG,
  INVITE_PATH_PREFIX,
  MAX_DECODED_PAYLOAD_BYTES,
  MAX_FRAGMENT_UTF8_BYTES,
  MAX_CONNECT_LINK_UTF8_BYTES,
  buildConnectLink,
  buildInviteLink,
  checkFreshness,
  parseConnectLink,
  parseInviteLink,
  type ConnectLegName,
  type FreshnessPolicy,
  type LinkConfig,
  type ParsedConnectLink,
  type ParsedInviteLink,
} from './links.ts';

export {
  DEFAULT_LIST_LIMIT,
  DEFAULT_RETRY_AFTER_SECONDS,
  MAX_CURSOR_ADVANCE,
  MAX_BODY_BYTES,
  MAX_LIST_LIMIT,
  MAX_MESSAGE_ID_BYTES,
  MAX_SAFE_RELAY_INTEGER,
  DEFAULT_RELAY_TIMEOUT_MS,
  RelayClient,
  RelayError,
  clampListLimit,
  decodeAppendResponse,
  decodeListResponse,
  encodeAppendRequest,
  mapRelayError,
  nextCursor,
  preflightBody,
  preflightMessageId,
  preflightPairId,
  type AppendRequest,
  type AppendResponse,
  type ListResponse,
  type RelayClientOptions,
  type RelayErrorCase,
  type RelayMessage,
} from './relay.ts';

/** The canonical serializer. Exported because anything you sign must go through it. */
export { canonicalize, canonicalBytes, type JsonObject, type JsonValue } from './internal/json.ts';

export * from './one-scan.ts';
export { MAX_DISPLAY_NAME_UTF8_BYTES, truncatedDisplayName } from './internal/validate.ts';
