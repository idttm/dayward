import { canonicalize, asObject, parseJson } from '../../src/internal/json.ts';
import { decodeMessageHeader, decodeProtocolMessage, encodeMessageHeader, encodeProtocolMessage } from '../../src/wire.ts';
import { decodeSealedEnvelope, encodeSealedEnvelope } from '../../src/envelope.ts';
import { decodeConnectAccept, encodeConnectAccept, decodeConnectRequest, encodeConnectRequest } from '../../src/connect.ts';
import { expectEqual, fail as failCase, score, type CaseHandler, type Outcome } from '../harness.ts';

/**
 * `wire_encoding.json` — decode the vector's (deliberately shuffled, sometimes hostile) input
 * and re-encode it canonically, then compare BYTES.
 *
 * Round-tripping is the only honest test here. Comparing parsed structures would hide every
 * single thing this set exists to pin: member order, the omission of absent optionals, the
 * flooring of fractional seconds, and the escaped forward solidus.
 */
const ROUND_TRIPS: Record<string, (input: string) => string> = {
  message_header: (input) => canonicalize(encodeMessageHeader(decodeMessageHeader(parseJson(input)))),
  protocol_message: (input) => canonicalize(encodeProtocolMessage(decodeProtocolMessage(input))),
  sealed_envelope: (input) => canonicalize(encodeSealedEnvelope(decodeSealedEnvelope(input))),
  connect_request: (input) => canonicalize(encodeConnectRequest(decodeConnectRequest(asObject(parseJson(input))))),
  connect_accept: (input) => canonicalize(encodeConnectAccept(decodeConnectAccept(asObject(parseJson(input))))),
};

export const wireEncoding: CaseHandler = (c): Outcome => {
  const roundTrip = ROUND_TRIPS[c.type as string];
  if (roundTrip === undefined) return failCase(`no round-trip registered for type '${String(c.type)}'`);
  return score(c, () => {
    const actual = roundTrip(c.input_json_utf8 as string);
    if (c.expected === 'reject') return;
    expectEqual(actual, c.canonical_json_utf8, 'canonical bytes');
  });
};
