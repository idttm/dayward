import { deepStrictEqual, ok, rejects, strictEqual, throws } from 'node:assert/strict';
import { describe, it } from 'node:test';

import {
  DEFAULT_LINK_CONFIG,
  DaywardError,
  Ed25519PrivateKey,
  MAX_BODY_BYTES,
  RelayClient,
  RelayError,
  X25519PrivateKey,
  X25519PublicKey,
  canonicalize,
  decodeAppendResponse,
  decodeBody,
  decodeListResponse,
  decodeProtocolMessage,
  decodeSignedEnvelope,
  derivePairIdChecked,
  encodeSignedEnvelope,
  mapRelayError,
  openFirstContact,
  openSigned,
  parseConnectLink,
  parseInviteLink,
  preflightBody,
  preflightMessageId,
  preflightPairId,
  seal,
  sealFirstContact,
} from '../src/index.ts';
import { parseJson } from '../src/internal/json.ts';
import { fromUtf8, utf8 } from '../src/internal/bytes.ts';

// Hostile input must be refused with this library's own error type, and accepted only in the
// one spelling the protocol allows. No shared vector covers these cases.

const HOST = DEFAULT_LINK_CONFIG.host;
const UUID = '6f1d5b2c-0a34-4f7e-9c11-8b2d3e4f5a60';
const MAILBOX = 'a'.repeat(64);

const code = (...expected: string[]) => (e: unknown) => {
  ok(e instanceof DaywardError, `threw ${String(e)}`);
  ok(expected.includes(e.code), `code ${e.code}, expected ${expected.join(' or ')}`);
  return true;
};

describe('strict JSON', () => {
  const bytes = (...values: number[]) => new Uint8Array(values);

  it('reports every malformed document as a DaywardError', () => {
    const documents: (string | Uint8Array)[] = [
      bytes(0x22, 0xff, 0x22),
      bytes(0x22, 0xed, 0xa0, 0x80, 0x22),
      bytes(0xef, 0xbb, 0xbf, 0x7b, 0x7d),
      '﻿{}',
      '['.repeat(200_000),
      '{"a":'.repeat(200_000),
      '{"t":"\\ud800"}',
      '{"t":"\\udc00\\ud800"}',
      '{"t":"\ud800"}',
      '{"\\ud800":1}',
      '{"a":NaN}',
      '{"a":1,"\\u0061":2}',
      '01', '1.', '.5', '+1', '-', '1e', '0x1', 'tru', 'nul', '"\n"', '"\\x"', '"\\u12"', '"', '', ' ',
      '[1,]', '{"a":1,}', '{a:1}', "{'a':1}", '[1 2]', '1 2', ' 1', '{"a"}',
    ];
    for (const document of documents) throws(() => parseJson(document), code('malformed_payload'));
  });

  it('decodes what JSON.parse decodes', () => {
    for (const text of [
      ' {"a" : [1, -0.5, 1e3, true, false, null, "x\\/\\u0041\\n\\"\\\\"], "b": {} , "c":[] }\n',
      '"\\ud83d\\ude00 😀"',
      '[[[]],[{}]]',
      '123',
      '"__proto__"',
    ]) {
      deepStrictEqual(parseJson(text), JSON.parse(text));
    }
    const proto = parseJson('{"__proto__":{"polluted":1}}') as Record<string, unknown>;
    strictEqual(Object.getPrototypeOf(proto), Object.prototype);
    strictEqual(proto.polluted, undefined);
  });

  it('never encodes an unpaired surrogate', () => {
    throws(() => canonicalize({ a: '\ud800' }), code('malformed_payload'));
    throws(() => canonicalize({ '\ud800': 'a' }), code('malformed_payload'));
    throws(() => preflightMessageId('\ud800'), code('bad_message_id'));
    throws(() => preflightBody('\ud800'), code('malformed_payload'));
  });

  it('keeps a BOM when decoding bytes, so that nothing is silently stripped', () => {
    strictEqual(fromUtf8(bytes(0xef, 0xbb, 0xbf, 0x41)), '﻿A');
  });
});

describe('integers', () => {
  const page = (token: string) =>
    `{"latest":${token},"messages":[{"body":"b","messageId":"m","receivedAt":${token},"seq":${token}}]}`;

  it('accepts every spelling of an integer', () => {
    for (const token of ['1', '1.0', '1e0', '1E+0', '10e-1', '0.1e1', '1.000000000000000000000000']) {
      strictEqual(decodeAppendResponse(`{"seq":${token},"duplicate":false}`).seq, 1);
      strictEqual(decodeListResponse(page(token)).messages[0]!.seq, 1);
    }
    for (const token of ['0', '-0', '0.0', '-0e5', '0e99999999999999999999']) {
      ok(Object.is(decodeListResponse(`{"latest":${token},"messages":[]}`).latest, 0), token);
    }
    strictEqual(decodeListResponse('{"latest":9007199254740991.0,"messages":[]}').latest, Number.MAX_SAFE_INTEGER);
  });

  it('refuses a fraction a double would round away, and everything else', () => {
    for (const token of [
      '1.5', '1.00000000000000000001', '0.99999999999999999999', '9007199254740990.9999999', '1e-400',
      '1e600000000', '-1e600000000', '1e-600000000', '9007199254740992', '9007199254740993', 'true', '"1"', 'null',
    ]) {
      throws(() => decodeAppendResponse(`{"seq":${token},"duplicate":false}`), code('malformed_payload'), token);
      throws(() => decodeListResponse(`{"latest":${token},"messages":[]}`), code('malformed_payload'), token);
    }
    const counter = (round: string) =>
      decodeProtocolMessage(
        '{"header":{"context_id":"c","message_id":"m","protocol_version":"0.1","sent_at":"2026-08-02T12:34:56Z"},' +
          '"intent":"meet.invite.v1","body_type":"counter","body":{"proposal_id":"p","title":"t",' +
          `"round":${round},"slots":[{"start":"2026-08-02T12:00:00Z","end":"2026-08-02T13:00:00Z"}]}}`,
      );
    strictEqual(counter('1.0').body.bodyType, 'counter');
    throws(() => counter('1.00000000000000000001'), code('malformed_payload'));
  });

  it('reads a very long number in linear time', { timeout: 10_000 }, () => {
    const token = `0.${'0'.repeat(2_000_000)}1`;
    throws(() => decodeAppendResponse(`{"seq":${token},"duplicate":false}`), code('malformed_payload'));
  });

  it('ignores such a number in an unknown member', () => {
    strictEqual(decodeAppendResponse('{"seq":1,"duplicate":false,"x":1.00000000000000000001}').seq, 1);
  });
});

describe('finalize nonce', () => {
  it('has one spelling in memory, whatever its case on the wire', () => {
    const slot = { start: '2026-08-02T12:00:00Z', end: '2026-08-02T13:00:00Z' };
    const nonce = 'ABCDEF'.padEnd(32, '0');
    const finalize = decodeBody('finalize', { nonce, proposal_id: 'p', slot });
    strictEqual(finalize.bodyType === 'finalize' && finalize.finalize.nonce, nonce.toLowerCase());
    const outcome = decodeBody('outcome', { outcome: 'finalized', nonce, slot });
    strictEqual(
      outcome.bodyType === 'outcome' && outcome.outcome.outcome === 'finalized' && outcome.outcome.nonce,
      nonce.toLowerCase(),
    );
  });
});

describe('links are checked on the raw string', () => {
  const cases: [string, string][] = [
    [`https://evil@${HOST}/i/ab#p=e30`, 'wrong_host'],
    [`https://${HOST}:443/i/ab#p=e30`, 'wrong_host'],
    [`https://${HOST}:99999/i/ab#p=e30`, 'wrong_host'],
    [`https://${HOST}./i/ab#p=e30`, 'wrong_host'],
    [`https://${HOST}#p=e30`, 'wrong_host'],
    [` https://${HOST}/i/ab#p=e30`, 'wrong_scheme'],
    [`https:/${HOST}/i/ab#p=e30`, 'wrong_scheme'],
    [`https:\\\\${HOST}/i/ab#p=e30`, 'wrong_scheme'],
    [`https://${HOST}/x/../i/ab#p=e30`, 'unsupported_path'],
    [`https://${HOST}//i/ab#p=e30`, 'unsupported_path'],
    [`https://${HOST}/i/a%2Db#p=e30`, 'invalid_context_id'],
    [`https://${HOST}/i/%E0%A4%A#p=e30`, 'invalid_context_id'],
    [`https://${HOST}/i/ab?x=1#p=e30`, 'invalid_context_id'],
    [`https://${HOST}/i/ab\n#p=e30`, 'invalid_link'],
    [`https://${HOST}/i/a\tb#p=e30`, 'invalid_link'],
    [`https://${HOST}/i/ab#p=e30 `, 'invalid_link'],
    [`https://${HOST}/i/ab#p=gIA`, 'malformed_payload'],
    [`https://${HOST}/i/ab#p=\ud800`, 'invalid_fragment_payload'],
    [`https://${HOST}/i`, 'unsupported_path'],
    ['not a url', 'wrong_scheme'],
  ];
  for (const [url, expected] of cases) {
    it(`${JSON.stringify(url)} is ${expected}`, () => throws(() => parseInviteLink(url), code(expected)));
  }

  it('and so are connect links', () => {
    throws(() => parseConnectLink(`https://${HOST}/connect/${UUID}?x=1#p=e30`, 'request'), code('invalid_link'));
    throws(() => parseConnectLink(`https://${HOST}/connect/${UUID}%0A#p=e30`, 'request'), code('invalid_link'));
  });

  it('no shape check accepts a trailing newline', () => {
    throws(() => preflightPairId(`${MAILBOX}\n`), code('bad_pair_id'));
  });
});

describe('relay pages', () => {
  it('a body with an unpaired surrogate does not block the other rows', () => {
    const { messages } = decodeListResponse(
      '{"latest":2,"messages":[{"seq":1,"messageId":"a","body":"\\ud800","receivedAt":1},' +
        '{"seq":2,"messageId":"b","body":"ok","receivedAt":1}]}',
    );
    strictEqual(messages[1]!.body, 'ok');
    throws(() => decodeSignedEnvelope(messages[0]!.body), code('malformed_payload'));
    throws(() => decodeSignedEnvelope(`{"jws":"${messages[0]!.body}"}`), code('malformed_payload'));
  });

  it('a 429 with a deeply nested body keeps its backoff', () => {
    const error = mapRelayError(429, '['.repeat(200_000), '7');
    strictEqual(error.case, 'rate_limited');
    strictEqual(error.retryAfterSeconds, 7);
  });

  /** `total` rows of `rowBytes` each, honouring since and limit, and recording every limit asked for. */
  function mailbox(total: number, rowBytes: number, limits: number[], declared: boolean): typeof globalThis.fetch {
    return (async (input: unknown) => {
      const url = new URL(String(input));
      const since = Number(url.searchParams.get('since'));
      const limit = Number(url.searchParams.get('limit'));
      limits.push(limit);
      const messages = [];
      for (let seq = since + 1; seq <= Math.min(total, since + limit); seq += 1) {
        messages.push({ seq, messageId: String(seq), body: 'x'.repeat(rowBytes), receivedAt: 1 });
      }
      const body = utf8(JSON.stringify({ latest: total, messages }));
      return new Response(body, { status: 200, headers: declared ? { 'content-length': String(body.length) } : {} });
    }) as typeof globalThis.fetch;
  }

  for (const declared of [true, false]) {
    it(`drain pages down and delivers every row (content-length: ${declared})`, async () => {
      const limits: number[] = [];
      const client = new RelayClient({
        baseUrl: 'https://relay.example.com',
        fetch: mailbox(150, MAX_BODY_BYTES, limits, declared),
      });
      const seen: number[] = [];
      for await (const m of client.drain(MAILBOX, 0, 500)) seen.push(m.seq);
      deepStrictEqual(seen, Array.from({ length: 150 }, (_, i) => i + 1));
      strictEqual(limits[0], 500);
      strictEqual(limits.filter((n) => n === 500).length, 1);
    });

    it(`one row over the ceiling is response_too_large (content-length: ${declared})`, async () => {
      const limits: number[] = [];
      const client = new RelayClient({
        baseUrl: 'https://relay.example.com',
        maxResponseBytes: 1000,
        fetch: mailbox(5, 2000, limits, declared),
      });
      await rejects(() => client.list(MAILBOX, 0), code('response_too_large'));
      deepStrictEqual(limits, [100, 50, 25, 12, 6, 3, 1]);
    });
  }

  it('the default page of maximum bodies fits', async () => {
    const limits: number[] = [];
    const client = new RelayClient({
      baseUrl: 'https://relay.example.com',
      fetch: mailbox(100, MAX_BODY_BYTES, limits, true),
    });
    strictEqual((await client.list(MAILBOX, 0)).messages.length, 100);
    deepStrictEqual(limits, [100]);
  });

  it('a network failure is transport_failed, and an oversized error page keeps its Retry-After', async () => {
    const broken = new RelayClient({
      baseUrl: 'https://relay.example.com',
      fetch: (async () => {
        throw new TypeError(`fetch failed https://relay.example.com/pair/${MAILBOX}/messages`);
      }) as typeof globalThis.fetch,
    });
    await rejects(() => broken.list(MAILBOX, 0), (e: unknown) => {
      code('transport_failed')(e);
      ok(!(e as Error).message.includes(MAILBOX));
      return true;
    });
    const limited = new RelayClient({
      baseUrl: 'https://relay.example.com',
      maxResponseBytes: 10,
      fetch: (async () =>
        new Response('x'.repeat(100), { status: 429, headers: { 'retry-after': '11' } })) as typeof globalThis.fetch,
    });
    await rejects(() => limited.list(MAILBOX, 0), (e: unknown) => {
      ok(e instanceof RelayError);
      deepStrictEqual([e.case, e.retryAfterSeconds], ['rate_limited', 11]);
      return true;
    });
  });

  it('refuses a BOM in front of a response', async () => {
    const client = new RelayClient({
      baseUrl: 'https://relay.example.com',
      fetch: (async () =>
        new Response(utf8('﻿{"latest":0,"messages":[]}'), { status: 200 })) as typeof globalThis.fetch,
    });
    await rejects(() => client.list(MAILBOX, 0), code('malformed_payload'));
  });
});

describe('signed envelopes', () => {
  const alice = { sign: Ed25519PrivateKey.generate(), agree: X25519PrivateKey.generate() };
  const bob = { sign: Ed25519PrivateKey.generate(), agree: X25519PrivateKey.generate() };
  const pairId = derivePairIdChecked(alice.sign.toDid(), bob.sign.toDid());
  const params = {
    plaintext: utf8('hello'),
    myAgreementPrivateKey: alice.agree,
    mySigningPrivateKey: alice.sign,
    peerAgreementPublicKey: bob.agree.publicKey,
    senderDid: alice.sign.toDid(),
    recipientDid: bob.sign.toDid(),
    pairId,
  };

  it('travel in a relay body as {"jws":"…"}', () => {
    const jws = seal(params);
    const body = encodeSignedEnvelope(jws);
    strictEqual(body, JSON.stringify({ jws }));
    const plaintext = openSigned({
      compactJws: decodeSignedEnvelope(body),
      peerSigningPublicKey: alice.sign.publicKey,
      myAgreementPrivateKey: bob.agree,
      peerAgreementPublicKey: alice.agree.publicKey,
      pairId,
      expectedRecipientDid: bob.sign.toDid(),
    });
    strictEqual(fromUtf8(plaintext), 'hello');
    throws(() => decodeSignedEnvelope(jws), code('malformed_payload'));
    throws(() => decodeSignedEnvelope('{"jws":"a","jws":"b"}'), code('malformed_payload'));
  });

  it('the first-contact wrapper key is not authenticated', () => {
    // u and its inverse mod p give one shared secret, so opening proves nothing about the key.
    const p = 2n ** 255n - 19n;
    const message = sealFirstContact(params);
    const raw = Buffer.from(message.senderAgreementPublicKey.toBase64(), 'base64').reverse();
    let base = BigInt(`0x${raw.toString('hex')}`);
    let inverse = 1n;
    for (let e = p - 2n; e > 0n; e >>= 1n) {
      if (e & 1n) inverse = (inverse * base) % p;
      base = (base * base) % p;
    }
    const other = Buffer.from(inverse.toString(16).padStart(64, '0'), 'hex').reverse().toString('base64');
    ok(other !== message.senderAgreementPublicKey.toBase64());
    const opened = openFirstContact(
      { ...message, senderAgreementPublicKey: X25519PublicKey.fromBase64(other) },
      { myAgreementPrivateKey: bob.agree, pairId, expectedRecipientDid: bob.sign.toDid() },
    );
    strictEqual(opened.senderDid, alice.sign.toDid());
  });
});
