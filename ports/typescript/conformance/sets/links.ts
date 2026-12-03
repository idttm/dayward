import {
  buildInviteLink,
  parseConnectLink,
  parseInviteLink,
  type ConnectLegName,
  type LinkConfig,
  MAX_CONNECT_LINK_UTF8_BYTES,
} from '../../src/links.ts';
import { canonicalize, parseJson } from '../../src/internal/json.ts';
import { encodeProtocolMessage } from '../../src/wire.ts';
import { fromBase64Url, toHexLower } from '../../src/internal/bytes.ts';
import {
  carrierHash,
  carrierMailbox,
  carrierMessageId,
  verifyConnectAckCarrier,
  verifyConnectAcceptCarrier,
  type ConnectAccept,
  type ConnectAck,
} from '../../src/connect.ts';
import { ConformanceMismatch, expectEqual, fail as failCase, score, type CaseHandler, type VectorCase } from '../harness.ts';

/**
 * `links.json` — the carried-link grammar.
 *
 * `signature_reproducibility` is PER CASE here, and it decides what a case can be scored on.
 * The `/i/` case is `"full"`: it carries no signature, so the URL is rebuilt from the decoded
 * message and compared byte for byte. The three `/connect*` cases are `"verify_only"`: their
 * `#j=` fragments are compact JWS whose signatures (and the composite-signed carriers of legs
 * 2 and 3) are hedged, so they are parsed and verified, never rebuilt.
 */
/**
 * `rejected_at` says WHICH LAYER refuses a case: the URL grammar, the payload decode, or the
 * pinned JWS purpose. Scoring it as well as the reason is what turns
 * `reject_connect_accept_on_connect_path` from "it rejected, somehow" into the thing the case
 * is actually for — proof that the path prefix let the payload through and only the purpose
 * header stopped it.
 */
const PHASE_OF_CODE: Readonly<Record<string, string>> = {
  wrong_scheme: 'link_parse',
  wrong_host: 'link_parse',
  unsupported_path: 'link_parse',
  missing_context_id: 'link_parse',
  invalid_context_id: 'link_parse',
  missing_fragment: 'link_parse',
  invalid_fragment_payload: 'link_parse',
  payload_too_large: 'link_parse',
  invalid_link: 'link_parse',
  legacy_protocol: 'link_parse',
  link_too_long: 'link_parse',
  proof_of_possession_failed: 'jws_purpose_check',
  session_mismatch: 'session_id_binding_check',
};

export const links: CaseHandler = (c, set) => {
  const config: LinkConfig = { host: set.host as string };
  const outcome = score(c, () => {
    const url = urlOf(c);
    const leg = legOf(url, set);

    if (leg === null) {
      const parsed = parseInviteLink(url, config);
      if (c.expected === 'reject') return;

      // The payload the vector states must be the payload we actually read.
      expectEqual(
        canonicalize(parseJson(fromBase64Url(c.payload_json_b64 as string))),
        canonicalize(encodeProtocolMessage(parsed.message)),
        'canonical payload',
      );
      // FULL reproducibility: an invite carries no signature, so the URL must rebuild exactly.
      if (c.signature_reproducibility === 'full') {
        expectEqual(buildInviteLink(parsed.message, config), url, 'rebuilt url');
      }
      return;
    }

    const parsed = parseConnectLink(url, leg, config);
    if (c.expected === 'reject') return;
    // Wire 0.2: the fragment IS the compact JWS (`#j=`), and the whole link fits 1536 bytes.
    expectEqual(parsed.compactJws, c.payload_jws, 'compact JWS');
    expectEqual(String(Buffer.byteLength(url, 'utf8')), String(c.url_utf8_bytes), 'url UTF-8 bytes');
    if (Buffer.byteLength(url, 'utf8') > MAX_CONNECT_LINK_UTF8_BYTES) throw new ConformanceMismatch('connect link over 1536 bytes');
    if (leg === 'request') return;

    // Legs 2 and 3 name a PQ carrier: check its bytes, hash, mailbox and relay id, then verify it
    // against the leg exactly as a client would after fetching it from the carrier mailbox.
    const carrier = fromBase64Url(c.carrier_b64u as string);
    expectEqual(String(carrier.length), String(c.carrier_bytes), 'carrier bytes');
    expectEqual(toHexLower(carrierHash(carrier)), c.carrier_hash_hex, 'carrier hash');
    expectEqual(carrierMessageId(carrier), c.carrier_message_id, 'carrier message id');
    const value = parsed.value as ConnectAccept | ConnectAck;
    expectEqual(toHexLower(value.pqCarrierHash), c.carrier_hash_hex, 'leg pq_carrier_hash');
    expectEqual(carrierMailbox(value.pqCarrierCapability), c.carrier_mailbox, 'carrier mailbox');
    if (leg === 'accept') {
      verifyConnectAcceptCarrier([carrier], value as ConnectAccept);
    } else {
      // §8.10.3 step 6 against the case's own leg-1 commitment (self-contained since the spec pass).
      const commitment = fromBase64Url(c.leg1_initiator_pq_signing_key_commitment_b64 as string);
      verifyConnectAckCarrier([carrier], value as ConnectAck, commitment);
    }
  });

  if (outcome.kind !== 'pass' || c.rejected_at === undefined) return outcome;

  // The verdict and reason already matched; now check we refused at the right LAYER. Anything
  // not in the table above is a payload-level refusal by construction, which is the residual
  // `payload_decode` phase.
  let observed = 'payload_decode';
  try {
    const url = urlOf(c);
    const leg = legOf(url, set);
    if (leg === null) parseInviteLink(url, config);
    else parseConnectLink(url, leg, config);
  } catch (e) {
    const code = (e as { code?: string }).code ?? '';
    observed = PHASE_OF_CODE[code] ?? 'payload_decode';
  }
  return observed === c.rejected_at
    ? outcome
    : failCase(`rejected at '${observed}', vector says '${String(c.rejected_at)}'`);
};

function urlOf(c: VectorCase): string {
  if (typeof c.url === 'string') return c.url;
  const r = c.url_repeat as { prefix: string; unit: string; count: number };
  return r.prefix + r.unit.repeat(r.count);
}

/**
 * Which parser to point at the URL. A real caller knows the leg from context (it just minted
 * the previous one); the vector set does not carry it as a field, so it is read off the path
 * prefix — which is exactly the piece of information the set then proves is NOT a security
 * boundary. Anything the prefix does not match falls to the invite parser, so a wrong-prefix
 * case is scored against a real parser rather than being quietly skipped.
 */
function legOf(url: string, set: { readonly [k: string]: unknown }): ConnectLegName | null {
  const prefixes = set.connect_path_prefixes as Record<string, string>;
  const after = url.slice(`https://`.length);
  const path = after.slice(after.indexOf('/'));
  if (path.startsWith(prefixes.leg2_accept as string)) return 'accept';
  if (path.startsWith(prefixes.leg3_ack as string)) return 'ack';
  if (path.startsWith(prefixes.leg1_request as string)) return 'request';
  return null;
}
