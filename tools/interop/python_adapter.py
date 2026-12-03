"""Test-only JSON-lines adapter (wire 0.2). Uses synthetic keys supplied by the matrix runner.

The request fields are documented in matrix.py's docstring.
"""
import json
import sys
from base64 import b64decode, b64encode

from dayward import Identity
from dayward.errors import DaywardError
from hashlib import sha256

from dayward.key_confirmation import ConfirmationLeg, RoleSlots, confirmation_tag, verify_confirmation_tag
from dayward.one_scan import (
    OneScanInvite, OneScanDeposit, OneScanConfirm, OneScanDecline, OneScanLockReceipt,
    OneScanFirstContactMessage, decode_qr,
)
from dayward.envelope import seal_signed_envelope, open_signed_envelope
from dayward.pair_secret import PairSecret
from dayward.pq import CompositeVerifyingKey
from dayward.wire import SignedEnvelope


def run(r):
    b = lambda k: b64decode(r[k], validate=True)
    op = r['op']
    if op == 'canonical':
        types = dict(invite=OneScanInvite, deposit=OneScanDeposit, confirm=OneScanConfirm,
                     decline=OneScanDecline, receipt=OneScanLockReceipt)
        return types[r['kind']].from_canonical_bytes(b('payload')).to_canonical_bytes()
    if op in ('tag', 'verify'):
        leg = ConfirmationLeg(r['leg'])
        keys = (dict(pair_secret=PairSecret(b('pair_secret'))) if leg.uses_pair_secret
                else dict(my_agreement_private_key=b('private'), peer_agreement_public_key=b('peer')))
        args = dict(leg=leg, session_id=r['session'], binding_hash=r['hash'],
                    slots=RoleSlots(r['a_did'], b('a_key'), r['b_did'], b('b_key')), **keys)
        if op == 'verify':
            # The port's own constant-time verification; raises on any mismatch.
            verify_confirmation_tag(b('tag'), **args)
            return b''
        return confirmation_tag(**args)
    if op == 'qr_hash':
        # The raw QR bytes as this port's QR decoder returns them, hashed.
        return sha256(decode_qr(r['qr'])[1]).hexdigest().encode()
    if op == 'mailbox':
        return OneScanInvite.from_canonical_bytes(b('payload')).mailbox_id.encode()
    if op == 'deposit_hash':
        return OneScanFirstContactMessage.from_canonical_bytes(b('payload')).deposit_binding_hash().encode()
    if op in ('seal', 'first_seal'):
        identity = Identity.from_private_bytes(signing=b('signing'), agreement=b('private'),
                                               pq_signing_seed=b('pq_seed'), kem_seed=b('kem_seed'))
        if op == 'first_seal':
            return OneScanFirstContactMessage.seal(
                b('payload'), sender=identity, recipient_agreement_public_key=b('peer'),
                recipient_did=r['recipient'], mid=r['mailbox']).to_canonical_bytes()
        return seal_signed_envelope(
            b('payload'), signing_key=identity.composite_signing_key, pair_secret=PairSecret(b('pair_secret')),
            sender_did=identity.did, recipient_did=r['recipient'], pair_id=r['mailbox']).to_canonical_bytes()
    if op == 'first_open':
        return OneScanFirstContactMessage.from_canonical_bytes(b('payload')).open_first_contact(
            recipient_agreement_private_key=b('private'), mid=r['mailbox'],
            expected_recipient_did=r['recipient'])[0]
    if op == 'open':
        return open_signed_envelope(
            SignedEnvelope.from_canonical_bytes(b('payload')),
            peer_verifying_key=CompositeVerifyingKey(b('signing_public'), b('signing_pq_public')),
            pair_secret=PairSecret(b('pair_secret')), pair_id=r['mailbox'],
            expected_recipient_did=r['recipient'])[1]
    raise ValueError('unknown operation')


for line in sys.stdin:
    try:
        result = {'ok': True, 'data': b64encode(run(json.loads(line))).decode()}
    except DaywardError as e:
        result = {'ok': False, 'error': str(e)}
    except Exception as e:
        result = {'ok': False, 'adapter_error': repr(e)}
    print(json.dumps(result), flush=True)
