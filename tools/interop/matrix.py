#!/usr/bin/env python3
"""Direct six-runtime pairing primitive matrix on wire 0.2. It certifies no deployed application.

Each process executes its SDK; the coordinator only supplies synthetic identities,
transports bytes, checks expected results, and injects faults. Never pass real keys.

The security values every pair depends on come from the PORTS' own code paths, not
from this coordinator: the QR payload hash (`qr_hash`: each port's QR decoder
returns the raw bytes it hashes), the mailbox (`mailbox`: each port decodes the
invite and derives it), the deposit binding hash (`deposit_hash`), every
confirmation tag check (`verify`: each port's constant-time verification, with
forged tags that must be refused) and every composite signature and envelope
(`first_seal`/`first_open` for the one-scan bodies under the X25519 bootstrap key,
`seal`/`open` for an active pair's PairSecret-keyed envelope). The coordinator's
own hashlib values are an independent cross-check only.

Wire 0.2 inputs (base64 unless noted), the same names for every adapter:
  identity     `signing`, `private` (X25519), `pq_seed` (ML-DSA-65 seed), `kem_seed` (X-Wing seed)
  first_seal   identity + `peer` (recipient X25519), `recipient` (DID), `mailbox`, `payload`
  seal         first_seal's + `pair_secret`, `peer_pq` (recipient ML-DSA-65 key); `mailbox` is the pairId
  open         `signing_public`, `signing_pq_public`, `pair_secret`, `recipient`, `mailbox`, `payload`
  tag / verify `pair_secret` on a PairSecret-keyed leg (`one_scan_claim`), else `private` + `peer`
The PairSecret is an INPUT here, like the keys: the coordinator derives it with the Python
port's X-Wing encapsulation (and checks the decapsulation agrees). Each port's own derivation
is pinned by its conformance runner (`pair_secret.json`), not by this matrix.
"""
import argparse
import base64
import hashlib
import itertools
import json
import selectors
import subprocess
import sys
import uuid
import urllib.request
import urllib.parse
from pathlib import Path

from dayward import Identity
from dayward.canonical import encode_canonical
from dayward.one_scan import derive_mailbox
from dayward.pair_secret import PairSecretParties, decapsulate_pair_secret, encapsulate_pair_secret

ROOT = Path(__file__).resolve().parents[2]
LANGUAGES = {'swift', 'python', 'typescript', 'go', 'kotlin', 'rust'}


def b64(value):
    return base64.b64encode(value).decode()


class Peer:
    def __init__(self, name, command):
        self.name = name
        self.process = subprocess.Popen(command, cwd=ROOT, stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, text=True, bufsize=1)
        self.checks = 0

    def request(self, *, reject=False, **request):
        self.process.stdin.write(json.dumps(request) + '\n')
        self.process.stdin.flush()
        with selectors.DefaultSelector() as ready:
            ready.register(self.process.stdout, selectors.EVENT_READ)
            if not ready.select(30):
                raise RuntimeError(f'{self.name}: adapter timed out')
        line = self.process.stdout.readline()
        if not line:
            raise RuntimeError(f'{self.name}: adapter exited {self.process.poll()}')
        result = json.loads(line)
        if 'adapter_error' in result:
            raise AssertionError(f'{self.name}: adapter error: {result}')
        self.checks += 1
        if reject:
            assert result['ok'] is False, (self.name, request['op'], 'accepted malicious input')
            assert result.get('error'), result
            return None
        assert result['ok'] is True, (self.name, request['op'], result)
        return base64.b64decode(result['data'], validate=True)

    def close(self):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()


class Party:
    """A synthetic wire 0.2 identity and the seeds an adapter rebuilds it from."""
    def __init__(self, n):
        self.seeds = dict(signing=bytes([n]) * 32, agreement=bytes([n + 1]) * 32,
                          pq_signing_seed=bytes([n + 100]) * 32, kem_seed=bytes([n + 160]) * 32)
        self.id = Identity.from_private_bytes(**self.seeds)
        self.did = self.id.did

    def secrets(self):
        return dict(signing=b64(self.seeds['signing']), private=b64(self.seeds['agreement']),
                    pq_seed=b64(self.seeds['pq_signing_seed']), kem_seed=b64(self.seeds['kem_seed']))


def flip_signature(jws):
    """The same compact JWS with one bit of its signature flipped."""
    parts = jws.split('.')
    signature = bytearray(base64.urlsafe_b64decode(parts[2] + '=' * (-len(parts[2]) % 4)))
    signature[0] ^= 1
    parts[2] = base64.urlsafe_b64encode(signature).decode().rstrip('=')
    return '.'.join(parts)


class LocalRelay:
    """Carry the messages through a relay on loopback; never contacts a deployed relay."""
    def __init__(self, url):
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != 'http' or parsed.hostname not in ('127.0.0.1', 'localhost', '::1'):
            raise ValueError('simulation requires an explicit loopback HTTP relay')
        self.url = url.rstrip('/')
        self.delivered = []

    def request(self, mailbox, body=None):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + '/pair/' + mailbox + '/messages', data=data,
                                     headers={'Content-Type': 'application/json'})
        with urllib.request.urlopen(req, timeout=10) as response:
            return json.load(response)

    def deliver(self, mailbox, payload):
        message_id = str(uuid.uuid4())
        message = dict(messageId=message_id, body=payload.decode())
        first = self.request(mailbox, message)
        # Simulate a lost append response: retry the exact persisted message ID/body.
        retry = self.request(mailbox, message)
        assert retry['duplicate'] is True and first['seq'] == retry['seq']
        # A conflicting retry must not overwrite the original body.
        conflict = self.request(mailbox, dict(messageId=message_id, body='tampered retry'))
        assert conflict['duplicate'] is True and conflict['seq'] == first['seq']
        page = self.request(mailbox)
        found = [m for m in reversed(page['messages']) if m['messageId'] == message_id]
        assert len(found) == 1 and found[0]['body'].encode() == payload
        self.delivered.append(dict(mailbox=mailbox, message_id=message_id, body_sha256=hashlib.sha256(payload).hexdigest()))
        return found[0]['body'].encode()


def run_pair(a, b, seed, relay=None):
    alice, bob, attacker = Party(seed), Party(seed + 2), Party(seed + 4)
    session = f'pair-{a.name}-{b.name}-{uuid.uuid4()}'
    cap = hashlib.sha256(session.encode()).digest()[:16]
    invite = dict(initiator_display_name="Alice 👩🏽‍💻 / فارسی", capability=cap.hex(),
                  initiator_did=alice.did, initiator_agreement_public_key=b64(alice.id.agreement_public_key),
                  session_id=session, expires_at='2099-12-01T10:00:00Z',
                  initiator_pq_signing_key_commitment=b64(alice.id.pq_signing_key_commitment))
    # Deliberate noncanonical whitespace: receivers must retain these raw QR bytes.
    qr = json.dumps(invite, ensure_ascii=False, indent=2).encode()
    qr_text = 'rdv1p:' + base64.urlsafe_b64encode(qr).decode().rstrip('=')
    canonical = encode_canonical(invite)
    qr_hashes, mailboxes = {}, {}
    for peer in (a, b):
        assert peer.request(op='canonical', kind='invite', payload=b64(qr)) == canonical
        malformed = dict(invite, initiator_display_name='spoof\u202e')
        peer.request(op='canonical', kind='invite', payload=b64(json.dumps(malformed).encode()), reject=True)
        duplicate = b'{"session_id":"wrong",' + canonical[1:]
        peer.request(op='canonical', kind='invite', payload=b64(duplicate), reject=True)
        # A 0.6 invite (no commitment) is refused.
        legacy = {k: v for k, v in invite.items() if k != 'initiator_pq_signing_key_commitment'}
        peer.request(op='canonical', kind='invite', payload=b64(json.dumps(legacy).encode()), reject=True)
        # Each port hashes the raw QR bytes its own decoder returns ...
        qr_hashes[peer.name] = peer.request(op='qr_hash', qr=qr_text).decode()
        peer.request(op='qr_hash', qr='rdv1q:' + qr_text[6:], reject=True)
        # ... and derives the mailbox from the invite it decoded.
        mailboxes[peer.name] = peer.request(op='mailbox', payload=b64(qr)).decode()
        upper = dict(invite, capability=cap.hex().upper())
        peer.request(op='mailbox', payload=b64(json.dumps(upper).encode()), reject=True)
    # Independent cross-checks only; the values used below are the ports'.
    assert qr_hashes[a.name] == qr_hashes[b.name] == hashlib.sha256(qr).hexdigest()
    assert mailboxes[a.name] == mailboxes[b.name] == derive_mailbox(cap)
    qrhash = qr_hashes[b.name]
    mailbox = mailboxes[b.name]

    def transcript(who, other, leg, binding, pair_secret=None):
        fields = dict(leg=leg, session=session, hash=binding,
                      a_did=alice.did, a_key=b64(alice.id.agreement_public_key),
                      b_did=bob.did, b_key=b64(bob.id.agreement_public_key))
        if pair_secret is not None:
            return dict(fields, pair_secret=b64(pair_secret))
        return dict(fields, private=b64(who.id.agreement_private_bytes), peer=b64(other.id.agreement_public_key))

    def tag(peer, who, other, leg, binding, pair_secret=None):
        return peer.request(op='tag', **transcript(who, other, leg, binding, pair_secret))

    def verify(peer, who, other, leg, binding, material, pair_secret=None):
        """The receiving port's own verification accepts the tag, refuses forgeries."""
        peer.request(op='verify', tag=b64(material), **transcript(who, other, leg, binding, pair_secret))
        flipped = bytes([material[0] ^ 1]) + material[1:]
        peer.request(op='verify', tag=b64(flipped), reject=True, **transcript(who, other, leg, binding, pair_secret))
        peer.request(op='verify', tag=b64(material), reject=True, **transcript(who, other, leg, '0' * 64, pair_secret))
        if pair_secret is not None:
            wrong = bytes([pair_secret[0] ^ 1]) + pair_secret[1:]
            peer.request(op='verify', tag=b64(material), reject=True, **transcript(who, other, leg, binding, wrong))
        else:
            peer.request(op='verify', tag=b64(material), reject=True, **transcript(who, attacker, leg, binding))

    def first_contact(sender_peer, sender, receiver_peer, receiver, raw):
        """A one-scan body: bootstrap-sealed, composite-signed by one port, opened by the other."""
        wrapper = sender_peer.request(op='first_seal', **sender.secrets(), peer=b64(receiver.id.agreement_public_key),
                                      recipient=receiver.did, mailbox=mailbox, payload=b64(raw))
        if relay:
            wrapper = relay.deliver(mailbox, wrapper)
        params = dict(op='first_open', private=b64(receiver.id.agreement_private_bytes),
                      recipient=receiver.did, mailbox=mailbox, payload=b64(wrapper))
        assert receiver_peer.request(**params) == raw
        receiver_peer.request(**dict(params, mailbox='0' * 64), reject=True)
        receiver_peer.request(**dict(params, recipient=attacker.did), reject=True)
        # Substituting an unsigned wrapper key cannot forge an authenticated body.
        for field, value in (('sender_agreement_public_key', attacker.id.agreement_public_key),
                             ('sender_agreement_public_key', bytes(32)),
                             ('sender_pq_signing_public_key', attacker.id.pq_signing_public_key)):
            tampered = dict(json.loads(wrapper), **{field: b64(value)})
            receiver_peer.request(**dict(params, payload=b64(json.dumps(tampered).encode())), reject=True)
        tampered = json.loads(wrapper)
        tampered['envelope']['jws'] = flip_signature(tampered['envelope']['jws'])
        receiver_peer.request(**dict(params, payload=b64(json.dumps(tampered).encode())), reject=True)
        return wrapper

    deposit_tag = tag(b, bob, alice, 'one_scan_deposit', qrhash)
    verify(a, alice, bob, 'one_scan_deposit', qr_hashes[a.name], deposit_tag)
    check_tag = tag(a, alice, bob, 'check_code', qr_hashes[a.name])
    assert check_tag == tag(b, bob, alice, 'check_code', qrhash)
    assert check_tag != deposit_tag
    deposit = dict(responder_display_name='Bob / 日本語', session_id=session, qr_payload_hash=qrhash,
                   responder_did=bob.did, responder_agreement_public_key=b64(bob.id.agreement_public_key),
                   key_confirmation=b64(deposit_tag),
                   responder_pq_signing_public_key=b64(bob.id.pq_signing_public_key),
                   responder_kem_public_key=b64(bob.id.kem_public_key))
    deposit_bytes = b.request(op='canonical', kind='deposit', payload=b64(json.dumps(deposit).encode()))
    assert deposit_bytes == a.request(op='canonical', kind='deposit', payload=b64(deposit_bytes))
    wrapper = first_contact(b, bob, a, alice, deposit_bytes)
    # Both ports compute the deposit binding hash from the wrapper themselves.
    dep_hash = a.request(op='deposit_hash', payload=b64(wrapper)).decode()
    assert dep_hash == b.request(op='deposit_hash', payload=b64(wrapper)).decode()
    jws = json.loads(wrapper)['envelope']['jws']
    assert dep_hash == hashlib.sha256(jws.encode()).hexdigest()  # independent cross-check

    # The shower encapsulates to the scanner's X-Wing key (a synthetic input; see the docstring).
    parties = PairSecretParties(
        initiator_did=alice.did, initiator_agreement_public_key=alice.id.agreement_public_key,
        initiator_pq_signing_public_key=alice.id.pq_signing_public_key,
        responder_did=bob.did, responder_agreement_public_key=bob.id.agreement_public_key,
        responder_pq_signing_public_key=bob.id.pq_signing_public_key,
        responder_kem_public_key=bob.id.kem_public_key)
    kem_ciphertext, secret = encapsulate_pair_secret(parties, my_agreement_private_key=alice.id.agreement_private_bytes)
    pair_secret = secret.raw
    assert decapsulate_pair_secret(parties, kem_private_key=bob.id.kem_key, kem_ciphertext=kem_ciphertext,
                                   my_agreement_private_key=bob.id.agreement_private_bytes).raw == pair_secret

    tags = []
    for leg, kind, field, extra, keyed in [
            ('one_scan_receipt', 'receipt', 'accepted_deposit_hash', {}, None),
            ('one_scan_claim', 'confirm', 'deposit_hash', dict(kem_ciphertext=b64(kem_ciphertext)), pair_secret),
            ('one_scan_decline', 'decline', 'declined_deposit_hash', {}, None)]:
        material = tag(a, alice, bob, leg, dep_hash, keyed)
        assert material == tag(b, bob, alice, leg, dep_hash, keyed)
        # The receiver's own verification path, including the receipt leg.
        verify(b, bob, alice, leg, dep_hash, material, keyed)
        tags.append(material)
        message = dict(session_id=session, key_confirmation=b64(material), **{field: dep_hash}, **extra)
        raw = a.request(op='canonical', kind=kind, payload=b64(json.dumps(message).encode()))
        assert raw == b.request(op='canonical', kind=kind, payload=b64(raw))
        # Confirm, decline, and receipt are structurally distinct, even before tag checks.
        other = 'decline' if kind == 'confirm' else 'confirm'
        b.request(op='canonical', kind=other, payload=b64(raw), reject=True)
        first_contact(a, alice, b, bob, raw)
    assert len(set(tags + [deposit_tag, check_tag])) == 5, 'confirmation legs collided'

    # The active pair: a PairSecret-keyed, composite-signed envelope in both directions.
    for sender_peer, sender, receiver_peer, receiver in ((a, alice, b, bob), (b, bob, a, alice)):
        payload = encode_canonical(dict(session_id=session, note=f'{sender_peer.name} to {receiver_peer.name}'))
        signed = sender_peer.request(op='seal', **sender.secrets(), pair_secret=b64(pair_secret),
                                     peer=b64(receiver.id.agreement_public_key),
                                     peer_pq=b64(receiver.id.pq_signing_public_key),
                                     recipient=receiver.did, mailbox=parties.pair_id, payload=b64(payload))
        params = dict(op='open', signing_public=b64(sender.id.signing_public_key),
                      signing_pq_public=b64(sender.id.pq_signing_public_key), pair_secret=b64(pair_secret),
                      recipient=receiver.did, mailbox=parties.pair_id, payload=b64(signed))
        assert receiver_peer.request(**params) == payload
        receiver_peer.request(**dict(params, signing_public=b64(attacker.id.signing_public_key)), reject=True)
        receiver_peer.request(**dict(params, signing_pq_public=b64(attacker.id.pq_signing_public_key)), reject=True)
        receiver_peer.request(**dict(params, recipient=attacker.did), reject=True)
        receiver_peer.request(**dict(params, pair_secret=b64(bytes([pair_secret[0] ^ 1]) + pair_secret[1:])), reject=True)
        wire = json.loads(signed)
        wire['jws'] = flip_signature(wire['jws'])
        receiver_peer.request(**dict(params, payload=b64(json.dumps(wire).encode())), reject=True)
    return {'initiator': a.name, 'scanner': b.name, 'result': 'pass'}


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--commands', type=Path, required=True, help='JSON map language -> argv list')
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--relay-url', help='optional relay on loopback HTTP that implements Spec/TRANSPORT.md')
    args = p.parse_args()
    relay = LocalRelay(args.relay_url) if args.relay_url else None
    commands = json.loads(args.commands.read_text())
    if set(commands) != LANGUAGES:
        raise SystemExit(f'All {len(LANGUAGES)} runtimes are required; no partial-matrix success.')
    peers = {}
    try:
        for name, command in commands.items():
            peers[name] = Peer(name, command)
        cases = []
        # Every ordered pair, each runtime with itself included: 36 role assignments.
        for seed, (an, bn) in enumerate(itertools.product(sorted(peers), repeat=2), start=10):
            cases.append(run_pair(peers[an], peers[bn], seed, relay))
            print(f'{an} -> {bn}: passed', flush=True)
        pairs = len(LANGUAGES) * (len(LANGUAGES) + 1) // 2
        assert len(cases) == len(LANGUAGES) ** 2, 'every pair in both roles, and every runtime with itself'
        receipt = dict(schema='dayward-direct-interop/v2', wire='0.2', ok=True, unordered_pairs=pairs,
                       role_assignments=len(cases), runtime_operations=sum(p.checks for p in peers.values()),
                       cases=cases, application_readiness='not_assessed',
                       local_relay_http=relay is not None,
                       relay_messages=len(relay.delivered) if relay else 0,
                       limitations=['synthetic peers', 'no application persistence or UI', 'no deployed relay'])
        if relay:
            args.output.with_suffix('.checkpoint.json').write_text(json.dumps(relay.delivered, indent=2) + '\n')
        args.output.write_text(json.dumps(receipt, indent=2) + '\n')
    finally:
        for peer in peers.values():
            peer.close()


if __name__ == '__main__':
    main()
