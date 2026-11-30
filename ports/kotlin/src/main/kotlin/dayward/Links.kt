package dayward

import dayward.internal.*

/**
 * The link host the conformance vectors use (`Spec/vectors/links.json`). It is test data, not a
 * service: a client sets its own host and pins it at build or configuration time.
 */
const val LINK_HOST = "share.example.com"
private const val LINK_SCHEME = "https://"
const val FRAGMENT_PREFIX = "p="
const val MAX_FRAGMENT_UTF8_BYTES = 32768
const val MAX_DECODED_PAYLOAD_BYTES = 24576
const val MAX_CONTEXT_ID_SCALARS = 128

val CONTEXT_ID_REGEX = Regex("^[A-Za-z0-9._-]{1,128}$")
val UUID_REGEX = Regex("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

enum class LinkKind(val pathPrefix: String, val purpose: JwsPurpose?) {
    INVITE("/i/", null),
    CONNECT_REQUEST("/connect/", JwsPurpose.CONNECT_REQUEST),
    CONNECT_ACCEPT("/connect-accept/", JwsPurpose.CONNECT_ACCEPT),
    CONNECT_ACK("/connect-ack/", JwsPurpose.CONNECT_ACK);

    val payloadType: String
        get() = when (this) {
            INVITE -> "dayward_protocol_message"
            CONNECT_REQUEST -> "signed_connect_request"
            CONNECT_ACCEPT -> "signed_connect_accept"
            CONNECT_ACK -> "signed_connect_ack"
        }
}

data class ParsedLink(val kind: LinkKind, val identifier: String, val payload: ByteArray, val url: String) {
    /**
     * The carried [ProtocolMessage] (`/i/` links) or [SignedConnectLeg] (connect links). Neither is
     * authenticated: a connect leg's signature still has to be verified, see [SignedConnectLeg].
     */
    fun decodePayload(): Any {
        return when (kind) {
            LinkKind.INVITE -> decodeInvite()
            else -> decodeConnect()
        }
    }
    private fun decodeInvite(): ProtocolMessage {
        val msg = try { ProtocolMessage.fromWire(parseJson(payload)) } catch (e: DaywardError) { throw DaywardError(e.code, e.message) }
        catch (e: Exception) { throw DaywardError("malformed_payload", e.message) }
        if (msg.header.contextId != identifier) throw DaywardError("context_id_mismatch", "path context_id != header")
        return msg
    }
    private fun decodeConnect(): SignedConnectLeg {
        val purpose = kind.purpose ?: throw DaywardError("malformed_payload")
        val jwsStr = try { requireString(asObject(parseJson(payload)), "jws") } catch (e: DaywardError) { throw DaywardError("malformed_payload", e.message) }
        // The header is checked before the payload is decoded (PROTOCOL.md §5.3): a leg carried on
        // the wrong path is a failed proof of possession, not a shape problem.
        val bodyBytes = try { peekPayload(jwsStr, purpose) } catch (e: DaywardError) {
            if (e.code == "invalid_header") throw DaywardError("proof_of_possession_failed", e.message)
            throw e
        }
        val bodyObj = try { asObject(parseJson(bodyBytes)) } catch (e: DaywardError) { throw DaywardError("malformed_payload", e.message) }
        val sessionId: String
        val body: Any
        when (kind) {
            LinkKind.CONNECT_REQUEST -> {
                val request = ConnectRequest.fromWire(bodyObj)
                sessionId = request.sessionId
                body = request
            }
            LinkKind.CONNECT_ACCEPT -> {
                val accept = ConnectAccept.fromWire(bodyObj)
                sessionId = accept.sessionId
                body = accept
            }
            LinkKind.CONNECT_ACK -> {
                val ack = ConnectAck.fromWire(bodyObj)
                sessionId = ack.sessionId
                body = ack
            }
            else -> throw DaywardError("malformed_payload")
        }
        if (sessionId != identifier) throw DaywardError("session_mismatch", "signed session_id != path segment")
        return SignedConnectLeg(kind, jwsStr, body)
    }
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is ParsedLink) return false
        return kind==other.kind && identifier==other.identifier && payload.contentEquals(other.payload) && url==other.url
    }
    override fun hashCode(): Int {
        var r = kind.hashCode()
        r = 31*r + identifier.hashCode()
        r = 31*r + payload.contentHashCode()
        r = 31*r + url.hashCode()
        return r
    }
}

/**
 * One connect leg as carried by a link. UNVERIFIED: the purpose header and the session_id binding
 * have been checked, the signature has not, so [body] is only what the sender claims. Pass [jws] to
 * [verifyConnectRequestPossession], [verifyConnectAcceptPossession] or [verifyConnectAck] and use
 * the value they return.
 */
data class SignedConnectLeg(val kind: LinkKind, val jws: String, val body: Any)

/**
 * Parses a link against one pinned [host]. Pass [expected] when a specific leg is awaited: a link
 * of any other kind is then refused before anything is decoded (TRANSPORT.md §14.3). The scheme and
 * the host are case-sensitive, and surrounding whitespace is refused: trim pasted text first.
 */
fun parseLink(url: String, host: String = LINK_HOST, expected: LinkKind? = null): ParsedLink {
    // The raw string is split here, never passed through a URL parser: normalisation (percent
    // decoding, dot segments, whitespace stripping) could turn an invalid link into a valid one.
    if (!url.startsWith(LINK_SCHEME)) throw DaywardError("wrong_scheme", "only https")
    if (url.any { it <= ' ' || it == '\u007F' }) throw DaywardError("invalid_link", "a space or a control character")
    val afterScheme = url.substring(LINK_SCHEME.length)
    // Split authority and path from the fragment
    val fragIdx = afterScheme.indexOf('#')
    val beforeFrag = if (fragIdx >= 0) afterScheme.substring(0, fragIdx) else afterScheme
    val fragment = if (fragIdx >= 0) afterScheme.substring(fragIdx + 1) else ""
    val slashIdx = beforeFrag.indexOf('/')
    val authority = if (slashIdx >= 0) beforeFrag.substring(0, slashIdx) else beforeFrag
    val path = if (slashIdx >= 0) beforeFrag.substring(slashIdx) else "/"
    // The whole authority is compared exactly, so userinfo, a port and another letter case are refused.
    if (authority != host) throw DaywardError("wrong_host", "expected $host")
    // Path prefix matching longest first
    val kind: LinkKind
    val segment: String
    // order by prefix length descending
    val candidates = LinkKind.values().sortedByDescending { it.pathPrefix.length }
    var found: LinkKind? = null
    var seg: String? = null
    for (c in candidates) {
        if (path.startsWith(c.pathPrefix)) {
            found = c
            seg = path.substring(c.pathPrefix.length)
            break
        }
    }
    if (found == null) throw DaywardError("unsupported_path", "no prefix matches")
    if (expected != null && found != expected) throw DaywardError("unsupported_path", "not a ${expected.pathPrefix} link")
    kind = found
    segment = seg!!
    val collapseInvalidLink = kind != LinkKind.INVITE

    fun refuse(reason: String): DaywardError {
        return DaywardError(if (collapseInvalidLink) "invalid_link" else reason, reason)
    }

    if (segment.isEmpty()) throw refuse("missing_context_id")
    if (kind == LinkKind.INVITE) {
        if (!CONTEXT_ID_REGEX.matches(segment)) throw DaywardError("invalid_context_id", segment)
    } else {
        if (!UUID_REGEX.matches(segment)) throw DaywardError("invalid_link", "connect segment must be UUID")
    }
    if (fragment.isEmpty()) throw refuse("missing_fragment")
    if (!fragment.startsWith(FRAGMENT_PREFIX)) throw refuse("invalid_fragment_payload")
    val encoded = fragment.substring(FRAGMENT_PREFIX.length)
    if (encoded.isEmpty()) throw refuse("invalid_fragment_payload")
    if (utf8ByteLength(encoded) > MAX_FRAGMENT_UTF8_BYTES) throw DaywardError("payload_too_large", "fragment over cap")
    val payload: ByteArray = try {
        fromBase64Url(encoded)
    } catch (e: DaywardError) {
        if (e.code == "unexpected_padding") throw DaywardError(if (collapseInvalidLink) "invalid_link" else "invalid_fragment_payload", e.message)
        throw DaywardError(if (collapseInvalidLink) "invalid_link" else "invalid_fragment_payload", e.message)
    }
    if (payload.size > MAX_DECODED_PAYLOAD_BYTES) throw DaywardError("payload_too_large", "decoded over cap")
    return ParsedLink(kind, segment, payload, url)
}

fun buildInviteLink(contextId: String, payload: ByteArray, host: String = LINK_HOST): String {
    if (!CONTEXT_ID_REGEX.matches(contextId)) throw DaywardError("invalid_context_id")
    if (utf8ByteLength(toBase64Url(payload)) > MAX_FRAGMENT_UTF8_BYTES) throw DaywardError("payload_too_large")
    return "https://$host${LinkKind.INVITE.pathPrefix}$contextId#$FRAGMENT_PREFIX${toBase64Url(payload)}"
}

fun buildConnectLink(kind: LinkKind, sessionId: String, payload: ByteArray, host: String = LINK_HOST): String {
    if (kind == LinkKind.INVITE) throw DaywardError("unsupported_path")
    if (!UUID_REGEX.matches(sessionId)) throw DaywardError("invalid_link")
    if (utf8ByteLength(toBase64Url(payload)) > MAX_FRAGMENT_UTF8_BYTES) throw DaywardError("payload_too_large")
    return "https://$host${kind.pathPrefix}$sessionId#$FRAGMENT_PREFIX${toBase64Url(payload)}"
}

// Freshness
data class FreshnessPolicy(val maxAgeSeconds: Long, val futureToleranceSeconds: Long)
val DEFAULT_FRESHNESS = FreshnessPolicy(72*3600L, 300L)

fun checkFreshness(sentAt: Instant, now: Instant, policy: FreshnessPolicy = DEFAULT_FRESHNESS) {
    val age = now.epochSeconds - sentAt.epochSeconds
    if (age > policy.maxAgeSeconds) throw DaywardError("link_expired", "older than ${policy.maxAgeSeconds}")
    if (-age > policy.futureToleranceSeconds) throw DaywardError("link_from_the_future", "future")
}
