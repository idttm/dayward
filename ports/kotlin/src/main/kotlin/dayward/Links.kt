package dayward

import dayward.internal.*

/**
 * The link host the conformance vectors use (`Spec/vectors/links.json`). It is test data, not a
 * service: a client sets its own host and pins it at build or configuration time.
 */
const val LINK_HOST = "share.example.com"
private const val LINK_SCHEME = "https://"
const val FRAGMENT_PREFIX = "p="
const val CONNECT_FRAGMENT_PREFIX = "j="
const val MAX_CONNECT_LINK_UTF8_BYTES = 1536
const val MAX_FRAGMENT_UTF8_BYTES = 32768
const val MAX_DECODED_PAYLOAD_BYTES = 24576
const val MAX_CONTEXT_ID_SCALARS = 128

val CONTEXT_ID_REGEX = Regex("^[A-Za-z0-9._-]{1,128}$")
/** Three non-empty base64url segments joined by two dots (TRANSPORT.md §14.3 step 9). */
private val COMPACT_JWS_REGEX = Regex("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$")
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
     * The carried [ProtocolMessage] (`/i/` links) or [SignedConnectLeg] (connect links; [payload] is
     * then the compact JWS's UTF-8). Neither is authenticated: a connect leg's signature still has to be verified, see [SignedConnectLeg].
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
        // Since wire 0.2 the fragment after `j=` IS the compact JWS (TRANSPORT.md §14.2).
        val jwsStr = String(payload, Charsets.UTF_8)
        // The header is checked before the payload is decoded (PROTOCOL.md §5.3): a leg carried on
        // the wrong path is a failed proof of possession, not a shape problem.
        val (_, payloadSeg, _) = try { checkHeader(jwsStr, purpose) } catch (e: DaywardError) {
            if (e.code == "invalid_header") throw DaywardError("proof_of_possession_failed", e.message)
            throw e
        }
        // TRANSPORT.md §14.4: for a connect link the decoded-payload cap bounds the JWS payload segment.
        if (payloadSeg.length.toLong() * 3 / 4 > MAX_DECODED_PAYLOAD_BYTES) throw DaywardError("payload_too_large", "decoded over cap")
        val bodyBytes = fromBase64Url(payloadSeg)
        if (bodyBytes.size > MAX_DECODED_PAYLOAD_BYTES) throw DaywardError("payload_too_large", "decoded over cap")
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
    fun refuse(reason: String): DaywardError = DaywardError(reason, reason)

    // TRANSPORT.md §14.3 step 5: a connect link over its cap is refused before anything is decoded.
    if (kind != LinkKind.INVITE && utf8ByteLength(url) > MAX_CONNECT_LINK_UTF8_BYTES) {
        throw DaywardError("link_too_long", "a connect link is at most $MAX_CONNECT_LINK_UTF8_BYTES bytes")
    }
    if (segment.isEmpty()) throw DaywardError(if (kind == LinkKind.INVITE) "missing_context_id" else "invalid_link", "an empty path segment")
    if (kind == LinkKind.INVITE) {
        if (!CONTEXT_ID_REGEX.matches(segment)) throw DaywardError("invalid_context_id", segment)
    } else {
        if (!UUID_REGEX.matches(segment)) throw DaywardError("invalid_link", "connect segment must be UUID")
    }
    if (kind != LinkKind.INVITE) {
        // Connect links: `#j=<compact JWS>` (wire 0.2), TRANSPORT.md §14.3 steps 7–10. No or an empty
        // fragment is `missing_fragment`; the 0.6 `p=` grammar is `legacy_protocol` (the other phone
        // needs an update); anything but `j=` + three non-empty base64url segments joined by two dots
        // is `invalid_fragment_payload`; then the size caps.
        if (fragment.isEmpty()) throw refuse("missing_fragment")
        if (fragment.startsWith(FRAGMENT_PREFIX)) throw DaywardError("legacy_protocol", "a Dayward 0.6 p= fragment on a connect path")
        if (!fragment.startsWith(CONNECT_FRAGMENT_PREFIX)) throw DaywardError("invalid_fragment_payload", "a connect fragment begins with j=")
        val jws = fragment.substring(CONNECT_FRAGMENT_PREFIX.length)
        if (jws.isEmpty()) throw DaywardError("invalid_fragment_payload", "empty j= fragment")
        if (!COMPACT_JWS_REGEX.matches(jws)) throw DaywardError("invalid_fragment_payload", "not a compact JWS")
        if (utf8ByteLength(jws) > MAX_FRAGMENT_UTF8_BYTES) throw DaywardError("payload_too_large", "fragment over cap")
        return ParsedLink(kind, segment, utf8(jws), url)
    }
    if (fragment.isEmpty()) throw refuse("missing_fragment")
    if (!fragment.startsWith(FRAGMENT_PREFIX)) throw refuse("invalid_fragment_payload")
    val encoded = fragment.substring(FRAGMENT_PREFIX.length)
    if (encoded.isEmpty()) throw refuse("invalid_fragment_payload")
    if (utf8ByteLength(encoded) > MAX_FRAGMENT_UTF8_BYTES) throw DaywardError("payload_too_large", "fragment over cap")
    val payload: ByteArray = try {
        fromBase64Url(encoded)
    } catch (e: DaywardError) {
        throw DaywardError("invalid_fragment_payload", e.message)
    }
    if (payload.size > MAX_DECODED_PAYLOAD_BYTES) throw DaywardError("payload_too_large", "decoded over cap")
    return ParsedLink(kind, segment, payload, url)
}

fun buildInviteLink(contextId: String, payload: ByteArray, host: String = LINK_HOST): String {
    if (!CONTEXT_ID_REGEX.matches(contextId)) throw DaywardError("invalid_context_id")
    if (utf8ByteLength(toBase64Url(payload)) > MAX_FRAGMENT_UTF8_BYTES) throw DaywardError("payload_too_large")
    return "https://$host${LinkKind.INVITE.pathPrefix}$contextId#$FRAGMENT_PREFIX${toBase64Url(payload)}"
}

/**
 * `https://<host>/<prefix>/<session_id>#j=<compact JWS>` (TRANSPORT.md §14.2). A connect link is
 * pasted into chats and shown as a QR, so it MUST stay at or under [MAX_CONNECT_LINK_UTF8_BYTES]
 * UTF-8 bytes (§14.4): a longer one is refused here (`link_too_long`).
 */
fun buildConnectLink(kind: LinkKind, sessionId: String, compactJws: String, host: String = LINK_HOST): String {
    val purpose = kind.purpose ?: throw DaywardError("unsupported_path")
    if (!UUID_REGEX.matches(sessionId)) throw DaywardError("invalid_link")
    checkHeader(compactJws, purpose)
    val link = "https://$host${kind.pathPrefix}$sessionId#$CONNECT_FRAGMENT_PREFIX$compactJws"
    if (utf8ByteLength(link) > MAX_CONNECT_LINK_UTF8_BYTES) throw DaywardError("link_too_long", "a connect link is at most $MAX_CONNECT_LINK_UTF8_BYTES bytes")
    return link
}

// Freshness
data class FreshnessPolicy(val maxAgeSeconds: Long, val futureToleranceSeconds: Long)
val DEFAULT_FRESHNESS = FreshnessPolicy(72*3600L, 300L)

fun checkFreshness(sentAt: Instant, now: Instant, policy: FreshnessPolicy = DEFAULT_FRESHNESS) {
    val age = now.epochSeconds - sentAt.epochSeconds
    if (age > policy.maxAgeSeconds) throw DaywardError("expired", "older than ${policy.maxAgeSeconds}")
    if (-age > policy.futureToleranceSeconds) throw DaywardError("sent_in_future", "ahead by more than ${policy.futureToleranceSeconds}")
}
