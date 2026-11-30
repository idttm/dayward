import { throws } from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  Ed25519PrivateKey,
  decodeListResponse,
  decodeProtocolMessage,
  decodeSealedEnvelope,
  decodeSignedLeg,
  parseConnectLink,
  parseInviteLink,
  signCompact,
  verifyConnectRequest,
} from '../src/index.ts';
import { toBase64Url, utf8 } from '../src/internal/bytes.ts';

describe('strict duplicate JSON boundaries', () => {
  it('rejects raw, escaped, and nested duplicates through protocol, link, and relay decoders', () => {
    const duplicatePayloads = [
      '{"a":1,"a":2}',
      '{"a":1,"\\u0061":2}',
      '{"outer":{"x":1,"\\u0078":2}}',
    ];

    for (const payload of duplicatePayloads) {
      throws(() => decodeProtocolMessage(payload));
      throws(() => decodeSealedEnvelope(payload));
      throws(() => decodeListResponse(payload));

      const signingKey = Ed25519PrivateKey.generate();
      const compact = signCompact('connect_request', utf8(payload), signingKey);
      throws(() => verifyConnectRequest(compact));

      const invite = `https://share.example.com/i/ctx-1#p=${toBase64Url(utf8(payload))}`;
      throws(() => parseInviteLink(invite));

      const wrapper = `{"jws":"x","extra":${payload}}`;
      const connect = `https://share.example.com/connect/123e4567-e89b-12d3-a456-426614174000#p=${toBase64Url(utf8(wrapper))}`;
      throws(() => parseConnectLink(connect, 'request'));

      throws(() => decodeSignedLeg(wrapper));
    }
  });
});
