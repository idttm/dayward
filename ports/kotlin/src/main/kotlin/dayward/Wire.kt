package dayward

import dayward.internal.*

const val PROTOCOL_VERSION = "0.2"

enum class Intent(val wire: String) {
    MEET_INVITE("meet.invite.v1"),
    PAIR_UNPAIR("pair.unpair.v1"),
    THREAD_MESSAGE("thread.message.v1");
    companion object {
        fun fromWire(s: String): Intent = values().find { it.wire == s } ?: throw DaywardError("unknown_intent", s)
    }
}

enum class BodyType(val wire: String) {
    PROPOSAL("proposal"),
    COUNTER("counter"),
    FINALIZE("finalize"),
    OUTCOME("outcome"),
    CONNECT_REQUEST("connect_request"),
    CONNECT_ACCEPT("connect_accept"),
    UNPAIR_NOTICE("unpair_notice"),
    ASK("ask"),
    TELL("tell");
    companion object {
        fun fromWire(s: String): BodyType = values().find { it.wire == s } ?: throw DaywardError("unknown_body_type", s)
    }
}

val BODY_TYPES = BodyType.values().map { it.wire }.toSet()
val INTENTS = Intent.values().map { it.wire }.toSet()

// TimeSlot
data class TimeSlot(val start: Instant, val end: Instant) {
    init {
        if (end.epochSeconds <= start.epochSeconds) throw DaywardError("malformed_payload", "slot end must be strictly after start")
    }
    fun toWire(): JsonObject {
        val m = mutableMapOf<String, JsonValue>()
        m["end"] = JsonString(end.toISOString())
        m["start"] = JsonString(start.toISOString())
        return JsonObject(m)
    }
    companion object {
        fun fromWire(v: JsonValue): TimeSlot {
            val o = asObject(v)
            val start = Instant.parse(requireString(o, "start"))
            val end = Instant.parse(requireString(o, "end"))
            return TimeSlot(start, end)
        }
    }
}

// Proposal
data class Proposal(
    val proposalId: String,
    val slots: List<TimeSlot>,
    val title: String,
    val location: String? = null,
    val note: String? = null
) {
    init {
        if (proposalId.isEmpty()) throw DaywardError("invalid_proposal_id", "proposal_id empty")
        // proposal_id is checked for non-emptiness only; it is not trimmed
        if (slots.size < 1 || slots.size > 5) throw DaywardError("malformed_payload", "slots 1..5 required")
        // duplicate slots are compared after decoding, by start and end
        val seen = mutableSetOf<String>()
        for (s in slots) {
            val key = "${s.start.epochSeconds}/${s.end.epochSeconds}"
            if (!seen.add(key)) throw DaywardError("malformed_payload", "duplicate slot")
        }
        checkedText(title, 200, true, "invalid_title")
        if (location != null) checkedText(location, 500, false, "invalid_location")
        if (note != null) checkedText(note, 2000, false, "invalid_note")
    }
    fun toWire(): JsonObject {
        val m = mutableMapOf<String, JsonValue>()
        m["proposal_id"] = JsonString(proposalId)
        m["slots"] = JsonArray(slots.map { it.toWire() })
        m["title"] = JsonString(title)
        if (location != null) m["location"] = JsonString(location)
        if (note != null) m["note"] = JsonString(note)
        return JsonObject(m)
    }
    companion object {
        fun fromWire(v: JsonValue): Proposal {
            val o = asObject(v)
            val pid = requireString(o, "proposal_id")
            // proposal_id validation non-empty only
            if (pid.isEmpty()) throw DaywardError("invalid_proposal_id", "empty")
            val slotsRaw = requireArray(o, "slots")
            val slots = slotsRaw.map { TimeSlot.fromWire(it) }
            val title = requireString(o, "title")
            val location = optionalString(o, "location")
            val note = optionalString(o, "note")
            return Proposal(pid, slots, title, location, note)
        }
    }
}

data class CounterProposal(
    val proposalId: String,
    val slots: List<TimeSlot>,
    val title: String,
    val round: Long,
    val location: String? = null,
    val note: String? = null
) {
    init {
        // reuse Proposal validation
        Proposal(proposalId, slots, title, location, note)
        if (round != 1L && round != 2L) throw DaywardError("invalid_round", "round must be 1 or 2")
    }
    fun toWire(): JsonObject {
        val base = Proposal(proposalId, slots, title, location, note).toWire()
        val m = base.map.toMutableMap()
        m["round"] = JsonNumber(round.toString(), java.math.BigDecimal(round))
        return JsonObject(m)
    }
    companion object {
        fun fromWire(v: JsonValue): CounterProposal {
            val o = asObject(v)
            val base = Proposal.fromWire(v)
            val round = requireInteger(o, "round")
            if (round != 1L && round != 2L) throw DaywardError("invalid_round", "round must be 1 or 2")
            return CounterProposal(base.proposalId, base.slots, base.title, round, base.location, base.note)
        }
    }
}

data class FinalizeBody(val proposalId: String, val slot: TimeSlot, val nonce: String) {
    init {
        if (proposalId.isEmpty()) throw DaywardError("invalid_proposal_id")
        if (!nonce.matches(Regex("^[0-9a-fA-F]{32}$"))) throw DaywardError("malformed_payload", "nonce must be 32 hex")
    }
    fun toWire(): JsonObject {
        val m = mutableMapOf<String, JsonValue>()
        m["nonce"] = JsonString(nonce.lowercase())
        m["proposal_id"] = JsonString(proposalId)
        m["slot"] = slot.toWire()
        return JsonObject(m)
    }
    companion object {
        fun fromWire(v: JsonValue): FinalizeBody {
            val o = asObject(v)
            val pid = requireString(o, "proposal_id")
            if (pid.isEmpty()) throw DaywardError("invalid_proposal_id")
            val slot = TimeSlot.fromWire(o.map["slot"] ?: throw DaywardError("malformed_payload", "missing slot"))
            val nonce = requireString(o, "nonce")
            if (!nonce.matches(Regex("^[0-9a-fA-F]{32}$"))) throw DaywardError("malformed_payload", "nonce must be 32 hex")
            return FinalizeBody(pid, slot, nonce.lowercase())
        }
    }
}

sealed class NegotiationOutcome {
    data class Finalized(val slot: TimeSlot, val nonce: String) : NegotiationOutcome()
    object Declined : NegotiationOutcome()
    object Expired : NegotiationOutcome()
    object Cancelled : NegotiationOutcome()

    fun toWire(): JsonObject {
        val m = mutableMapOf<String, JsonValue>()
        when (this) {
            is Finalized -> {
                m["outcome"] = JsonString("finalized")
                m["slot"] = slot.toWire()
                m["nonce"] = JsonString(nonce.lowercase())
            }
            is Declined -> m["outcome"] = JsonString("declined")
            is Expired -> m["outcome"] = JsonString("expired")
            is Cancelled -> m["outcome"] = JsonString("cancelled")
        }
        return JsonObject(m)
    }
    companion object {
        fun fromWire(v: JsonValue): NegotiationOutcome {
            val o = asObject(v)
            val raw = requireString(o, "outcome")
            return when (raw) {
                "finalized" -> {
                    val slot = TimeSlot.fromWire(o.map["slot"] ?: throw DaywardError("malformed_payload"))
                    val nonce = requireString(o, "nonce")
                    if (!nonce.matches(Regex("^[0-9a-fA-F]{32}$"))) throw DaywardError("malformed_payload")
                    Finalized(slot, nonce.lowercase())
                }
                "declined" -> Declined
                "expired" -> Expired
                "cancelled" -> Cancelled
                else -> throw DaywardError("malformed_payload", "invalid outcome $raw")
            }
        }
    }
}

const val UNPAIR_NOTICE_KIND = "rdv-unpair-v1"

data class UnpairNotice(val pairId: String, val sentAt: Instant, val reason: String, val kind: String = UNPAIR_NOTICE_KIND) {
    init {
        if (kind != UNPAIR_NOTICE_KIND) throw DaywardError("unpair_kind_mismatch", kind)
        if (reason != "user_unpaired") throw DaywardError("invalid_reason", reason)
    }
    fun toWire(): JsonObject {
        val m = mutableMapOf<String, JsonValue>()
        m["kind"] = JsonString(kind)
        m["pair_id"] = JsonString(pairId)
        m["reason"] = JsonString(reason)
        m["sent_at"] = JsonString(sentAt.toISOString())
        return JsonObject(m)
    }
    companion object {
        fun fromWire(v: JsonValue): UnpairNotice {
            val o = asObject(v)
            val kind = requireString(o, "kind")
            if (kind != UNPAIR_NOTICE_KIND) throw DaywardError("unpair_kind_mismatch", kind)
            val pairId = requireString(o, "pair_id")
            val sentAt = Instant.parse(requireString(o, "sent_at"))
            val reason = requireString(o, "reason")
            if (reason != "user_unpaired") throw DaywardError("invalid_reason", reason)
            return UnpairNotice(pairId, sentAt, reason, kind)
        }
    }
}

const val ASK_TEXT_MAX = 2000
const val TELL_TEXT_MAX = 4000
val THREAD_EXPIRES_AT_MIN = Instant.parse("2026-01-01T00:00:00Z")
val THREAD_EXPIRES_AT_MAX = Instant.parse("2100-01-01T00:00:00Z")

data class Ask(val text: String, val expiresAt: Instant? = null) {
    init {
        checkedThreadText(text, ASK_TEXT_MAX, "ask.text")
        if (expiresAt != null) {
            if (expiresAt.epochSeconds < THREAD_EXPIRES_AT_MIN.epochSeconds || expiresAt.epochSeconds > THREAD_EXPIRES_AT_MAX.epochSeconds) throw DaywardError("thread_expires_at_out_of_range", expiresAt.toISOString())
        }
    }
    fun toWire(): JsonObject {
        val m = mutableMapOf<String, JsonValue>()
        m["text"] = JsonString(text)
        if (expiresAt != null) m["expires_at"] = JsonString(expiresAt.toISOString())
        return JsonObject(m)
    }
    companion object {
        fun fromWire(v: JsonValue): Ask {
            val o = asObject(v)
            val text = requireString(o, "text")
            val rawExpires = optionalString(o, "expires_at")
            val expiresAt = if (rawExpires == null) null else Instant.parse(rawExpires)
            return Ask(text, expiresAt)
        }
    }
}

data class Tell(val text: String) {
    init { checkedThreadText(text, TELL_TEXT_MAX, "tell.text") }
    fun toWire(): JsonObject {
        val m = mutableMapOf<String, JsonValue>()
        m["text"] = JsonString(text)
        return JsonObject(m)
    }
    companion object {
        fun fromWire(v: JsonValue): Tell {
            val o = asObject(v)
            val text = requireString(o, "text")
            return Tell(text)
        }
    }
}

data class MessageHeader(
    val protocolVersion: String,
    val contextId: String,
    val messageId: String,
    val sentAt: Instant,
    val causationId: String? = null
) {
    fun toWire(): JsonObject {
        val m = mutableMapOf<String, JsonValue>()
        m["context_id"] = JsonString(contextId)
        m["message_id"] = JsonString(messageId)
        m["protocol_version"] = JsonString(protocolVersion)
        m["sent_at"] = JsonString(sentAt.toISOString())
        if (causationId != null) m["causation_id"] = JsonString(causationId)
        return JsonObject(m)
    }
    companion object {
        fun fromWire(v: JsonValue): MessageHeader {
            val o = asObject(v)
            val pv = requireString(o, "protocol_version")
            val ctx = requireString(o, "context_id")
            val mid = requireString(o, "message_id")
            val sentAt = Instant.parse(requireString(o, "sent_at"))
            val causationId = optionalString(o, "causation_id")
            return MessageHeader(pv, ctx, mid, sentAt, causationId)
        }
    }
}

// Sealed interface for MessageBody
sealed class MessageBody {
    data class ProposalBody(val proposal: Proposal) : MessageBody()
    data class CounterBody(val counter: CounterProposal) : MessageBody()
    data class FinalizeBodyWrapper(val finalize: FinalizeBody) : MessageBody()
    data class OutcomeBody(val outcome: NegotiationOutcome) : MessageBody()
    data class ConnectRequestBody(val request: ConnectRequest) : MessageBody()
    data class ConnectAcceptBody(val accept: ConnectAccept) : MessageBody()
    data class UnpairNoticeBody(val notice: UnpairNotice) : MessageBody()
    data class AskBody(val ask: Ask) : MessageBody()
    data class TellBody(val tell: Tell) : MessageBody()
}

data class ProtocolMessage(
    val header: MessageHeader,
    val intent: Intent,
    val bodyType: BodyType,
    val body: MessageBody
) {
    fun toWire(): JsonObject {
        val m = mutableMapOf<String, JsonValue>()
        m["body"] = when (body) {
            is MessageBody.ProposalBody -> body.proposal.toWire()
            is MessageBody.CounterBody -> body.counter.toWire()
            is MessageBody.FinalizeBodyWrapper -> body.finalize.toWire()
            is MessageBody.OutcomeBody -> body.outcome.toWire()
            is MessageBody.ConnectRequestBody -> body.request.toWire()
            is MessageBody.ConnectAcceptBody -> body.accept.toWire()
            is MessageBody.UnpairNoticeBody -> body.notice.toWire()
            is MessageBody.AskBody -> body.ask.toWire()
            is MessageBody.TellBody -> body.tell.toWire()
        }
        m["body_type"] = JsonString(bodyType.wire)
        m["header"] = header.toWire()
        m["intent"] = JsonString(intent.wire)
        return JsonObject(m)
    }
    fun toCanonicalBytes(): ByteArray = canonicalBytes(toWire())
    companion object {
        fun fromWire(v: JsonValue): ProtocolMessage {
            val o = asObject(v)
            val header = MessageHeader.fromWire(o.map["header"] ?: throw DaywardError("malformed_payload", "missing header"))
            if (header.protocolVersion != PROTOCOL_VERSION) throw DaywardError("unsupported_protocol_version", header.protocolVersion)
            val rawIntent = requireString(o, "intent")
            val intent = try { Intent.fromWire(rawIntent) } catch (e: DaywardError) { throw DaywardError("unknown_intent", rawIntent) }
            val rawBodyType = requireString(o, "body_type")
            val bodyType = try { BodyType.fromWire(rawBodyType) } catch (e: DaywardError) { throw DaywardError("unknown_body_type", rawBodyType) }
            val rawBody = o.map["body"] ?: throw DaywardError("malformed_payload", "missing body")
            // body_type is checked before the body is decoded.
            val body: MessageBody = when (bodyType) {
                BodyType.PROPOSAL -> MessageBody.ProposalBody(Proposal.fromWire(rawBody))
                BodyType.COUNTER -> MessageBody.CounterBody(CounterProposal.fromWire(rawBody))
                BodyType.FINALIZE -> MessageBody.FinalizeBodyWrapper(FinalizeBody.fromWire(rawBody))
                BodyType.OUTCOME -> MessageBody.OutcomeBody(NegotiationOutcome.fromWire(rawBody))
                BodyType.CONNECT_REQUEST -> MessageBody.ConnectRequestBody(ConnectRequest.fromWire(asObject(rawBody)))
                BodyType.CONNECT_ACCEPT -> MessageBody.ConnectAcceptBody(ConnectAccept.fromWire(asObject(rawBody)))
                BodyType.UNPAIR_NOTICE -> MessageBody.UnpairNoticeBody(UnpairNotice.fromWire(rawBody))
                BodyType.ASK -> MessageBody.AskBody(Ask.fromWire(rawBody))
                BodyType.TELL -> MessageBody.TellBody(Tell.fromWire(rawBody))
            }
            return ProtocolMessage(header, intent, bodyType, body)
        }
        fun fromCanonicalBytes(bytes: ByteArray): ProtocolMessage = fromWire(parseJson(bytes))
        fun fromJsonString(s: String): ProtocolMessage = fromWire(parseJson(s))
    }
}

data class SealedEnvelope(val sealed: ByteArray, val senderDid: String, val recipientDid: String, val pairId: String) {
    init {
        if (!isValidDidKey(senderDid)) throw DaywardError("invalid_sender_did", senderDid)
        if (!isValidDidKey(recipientDid)) throw DaywardError("invalid_recipient_did", recipientDid)
        if (pairId.isEmpty()) throw DaywardError("invalid_pair_id", "empty")
        // SECURITY.md §15.4 on an IDENTIFIER. A pair_id is a derived SHA-256 hex string that
        // nothing renders to a human, so the reordering attack does not reach it; the screen is
        // here because a bidi control in an opaque identifier has no legitimate reading at all,
        // and because this layer deliberately does not require 64 hex — so nothing else on this
        // path would notice. `reject_sealed_envelope_with_bidi_control_pair_id`.
        if (hasDisallowedControl(pairId)) throw DaywardError("invalid_pair_id", "control or bidi char")
    }
    fun toWire(): JsonObject {
        val m = mutableMapOf<String, JsonValue>()
        m["pair_id"] = JsonString(pairId)
        m["recipient_did"] = JsonString(recipientDid)
        m["sealed"] = JsonString(toBase64Std(sealed))
        m["sender_did"] = JsonString(senderDid)
        return JsonObject(m)
    }
    fun toCanonicalBytes(): ByteArray = canonicalBytes(toWire())
    companion object {
        fun fromWire(v: JsonValue): SealedEnvelope {
            val o = asObject(v)
            val senderDid = requireString(o, "sender_did", "invalid_sender_did")
            val recipientDid = requireString(o, "recipient_did", "invalid_recipient_did")
            val pairId = requireString(o, "pair_id", "invalid_pair_id")
            // Validate DIDs
            if (!isValidDidKey(senderDid)) throw DaywardError("invalid_sender_did")
            if (!isValidDidKey(recipientDid)) throw DaywardError("invalid_recipient_did")
            // Same screen as the constructor above — the two must not drift apart.
            if (pairId.isEmpty() || hasDisallowedControl(pairId)) throw DaywardError("invalid_pair_id")
            val sealedB64 = requireString(o, "sealed", "malformed_payload")
            val sealed = try { fromBase64Std(sealedB64) } catch (e: DaywardError) { throw DaywardError("malformed_payload", e.message) }
            return SealedEnvelope(sealed, senderDid, recipientDid, pairId)
        }
        fun fromCanonicalBytes(bytes: ByteArray): SealedEnvelope = fromWire(parseJson(bytes))
        fun fromJsonString(s: String): SealedEnvelope = fromWire(parseJson(s))
    }
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is SealedEnvelope) return false
        return sealed.contentEquals(other.sealed) && senderDid == other.senderDid && recipientDid == other.recipientDid && pairId == other.pairId
    }
    override fun hashCode(): Int {
        var result = sealed.contentHashCode()
        result = 31 * result + senderDid.hashCode()
        result = 31 * result + recipientDid.hashCode()
        result = 31 * result + pairId.hashCode()
        return result
    }
}

data class SignedEnvelope(val jws: String) {
    fun toWire(): JsonObject {
        val m = mutableMapOf<String, JsonValue>()
        m["jws"] = JsonString(jws)
        return JsonObject(m)
    }
    fun toCanonicalBytes(): ByteArray = canonicalBytes(toWire())
    companion object {
        fun fromWire(v: JsonValue): SignedEnvelope {
            val o = asObject(v)
            val jws = requireString(o, "jws")
            return SignedEnvelope(jws)
        }
        fun fromCanonicalBytes(bytes: ByteArray): SignedEnvelope = fromWire(parseJson(bytes))
    }
}
