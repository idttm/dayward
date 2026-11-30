#!/usr/bin/env python3
"""Direct six-runtime pairing primitive matrix. It certifies no deployed application.

Each process executes its SDK; the coordinator only supplies synthetic identities,
transports bytes, checks expected results, and injects faults. Never pass real keys.

The security values every pair depends on come from the PORTS' own code paths, not
from this coordinator: the QR payload hash (`qr_hash`: each port's QR decoder
returns the raw bytes it hashes), the mailbox (`mailbox`: each port decodes the
invite and derives it), the deposit binding hash (`deposit_hash`) and every
confirmation tag check (`verify`: each port's constant-time verification, with
forged tags that must be refused). The coordinator's own hashlib values are an
independent cross-check only.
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


def identity(n):
    return Identity.from_private_bytes(signing=bytes([n]) * 32, agreement=bytes([n + 1]) * 32)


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
    alice, bob, attacker = identity(seed), identity(seed + 2), identity(seed + 4)
    session = f'pair-{a.name}-{b.name}-{uuid.uuid4()}'
    cap = hashlib.sha256(session.encode()).digest()[:16]
    invite = dict(initiator_display_name="Alice 👩🏽‍💻 / فارسی", capability=cap.hex(),
                  initiator_did=alice.did, initiator_agreement_public_key=b64(alice.agreement_public_key),
                  session_id=session, expires_at='2099-12-01T10:00:00Z')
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

    def transcript(who, other, leg, binding):
        return dict(leg=leg, session=session, hash=binding,
                    a_did=alice.did, a_key=b64(alice.agreement_public_key),
                    b_did=bob.did, b_key=b64(bob.agreement_public_key),
                    private=b64(who.agreement_private_bytes), peer=b64(other.agreement_public_key))

    def tag(peer, who, other, leg, binding):
        return peer.request(op='tag', **transcript(who, other, leg, binding))

    def verify(peer, who, other, leg, binding, material):
        """The receiving port's own verification accepts the tag, refuses forgeries."""
        peer.request(op='verify', tag=b64(material), **transcript(who, other, leg, binding))
        flipped = bytes([material[0] ^ 1]) + material[1:]
        peer.request(op='verify', tag=b64(flipped), reject=True, **transcript(who, other, leg, binding))
        peer.request(op='verify', tag=b64(material), reject=True, **transcript(who, other, leg, '0' * 64))
        peer.request(op='verify', tag=b64(material), reject=True, **transcript(who, attacker, leg, binding))

    deposit_tag = tag(b, bob, alice, 'one_scan_deposit', qrhash)
    verify(a, alice, bob, 'one_scan_deposit', qr_hashes[a.name], deposit_tag)
    check_tag = tag(a, alice, bob, 'check_code', qr_hashes[a.name])
    assert check_tag == tag(b, bob, alice, 'check_code', qrhash)
    assert check_tag != deposit_tag
    deposit = dict(responder_display_name='Bob / 日本語', session_id=session, qr_payload_hash=qrhash,
                   responder_did=bob.did, responder_agreement_public_key=b64(bob.agreement_public_key),
                   key_confirmation=b64(deposit_tag))
    deposit_bytes = b.request(op='canonical', kind='deposit', payload=b64(json.dumps(deposit).encode()))
    assert deposit_bytes == a.request(op='canonical', kind='deposit', payload=b64(deposit_bytes))
    wrapper = b.request(op='first_seal', signing=b64(bob.signing_private_bytes),
                        private=b64(bob.agreement_private_bytes), peer=b64(alice.agreement_public_key),
                        recipient=alice.did, mailbox=mailbox, payload=b64(deposit_bytes))
    if relay:
        wrapper = relay.deliver(mailbox, wrapper)
    open_params = dict(op='first_open', private=b64(alice.agreement_private_bytes),
                       recipient=alice.did, mailbox=mailbox, payload=b64(wrapper))
    assert a.request(**open_params) == deposit_bytes
    a.request(**dict(open_params, mailbox='0' * 64), reject=True)
    a.request(**dict(open_params, recipient=attacker.did), reject=True)
    # Substituting the unsigned first-contact key cannot forge an authenticated deposit.
    tampered = json.loads(wrapper)
    tampered['sender_agreement_public_key'] = b64(attacker.agreement_public_key)
    a.request(**dict(open_params, payload=b64(json.dumps(tampered).encode())), reject=True)
    tampered['sender_agreement_public_key'] = b64(bytes(32))
    a.request(**dict(open_params, payload=b64(json.dumps(tampered).encode())), reject=True)
    # Both ports compute the deposit binding hash from the wrapper themselves.
    dep_hash = a.request(op='deposit_hash', payload=b64(wrapper)).decode()
    assert dep_hash == b.request(op='deposit_hash', payload=b64(wrapper)).decode()
    jws = json.loads(wrapper)['envelope']['jws']
    assert dep_hash == hashlib.sha256(jws.encode()).hexdigest()  # independent cross-check
    tags = []
    for leg, kind, field in [('one_scan_receipt', 'receipt', 'accepted_deposit_hash'),
                             ('one_scan_claim', 'confirm', 'deposit_hash'),
                             ('one_scan_decline', 'decline', 'declined_deposit_hash')]:
        material = tag(a, alice, bob, leg, dep_hash)
        assert material == tag(b, bob, alice, leg, dep_hash)
        # The receiver's own verification path, including the receipt leg.
        verify(b, bob, alice, leg, dep_hash, material)
        tags.append(material)
        message = dict(session_id=session, key_confirmation=b64(material), **{field: dep_hash})
        raw = a.request(op='canonical', kind=kind, payload=b64(json.dumps(message).encode()))
        assert raw == b.request(op='canonical', kind=kind, payload=b64(raw))
        # Confirm, decline, and receipt are structurally distinct, even before tag checks.
        other = 'decline' if kind == 'confirm' else 'confirm'
        b.request(op='canonical', kind=other, payload=b64(raw), reject=True)
        signed = a.request(op='seal', signing=b64(alice.signing_private_bytes),
                           private=b64(alice.agreement_private_bytes), peer=b64(bob.agreement_public_key),
                           recipient=bob.did, mailbox=mailbox, payload=b64(raw))
        if relay:
            signed = relay.deliver(mailbox, signed)
        params = dict(op='open', private=b64(bob.agreement_private_bytes), peer=b64(alice.agreement_public_key),
                      signing_public=b64(alice.signing_public_key), recipient=bob.did, mailbox=mailbox, payload=b64(signed))
        assert b.request(**params) == raw
        b.request(**dict(params, signing_public=b64(attacker.signing_public_key)), reject=True)
        b.request(**dict(params, recipient=attacker.did), reject=True)
        wire = json.loads(signed)
        parts = wire['jws'].split('.')
        signature = bytearray(base64.urlsafe_b64decode(parts[2] + '=='))
        signature[0] ^= 1
        parts[2] = base64.urlsafe_b64encode(signature).decode().rstrip('=')
        wire['jws'] = '.'.join(parts)
        b.request(**dict(params, payload=b64(json.dumps(wire).encode())), reject=True)
    assert len(set(tags + [deposit_tag, check_tag])) == 5, 'confirmation legs collided'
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
        for seed, (an, bn) in enumerate(itertools.permutations(sorted(peers), 2), start=10):
            cases.append(run_pair(peers[an], peers[bn], seed, relay))
            print(f'{an} -> {bn}: passed', flush=True)
        pairs = len(LANGUAGES) * (len(LANGUAGES) - 1) // 2
        assert len(cases) == 2 * pairs, 'every pair in both roles'
        receipt = dict(schema='dayward-direct-interop/v1', ok=True, unordered_pairs=pairs,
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
