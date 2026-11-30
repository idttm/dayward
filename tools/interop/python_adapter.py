"""Test-only JSON-lines adapter. Uses synthetic keys supplied by the matrix runner."""
import json
import sys
from base64 import b64decode, b64encode

from dayward import Identity
from dayward.canonical import decode_json
from dayward.errors import DaywardError
from hashlib import sha256

from dayward.key_confirmation import ConfirmationLeg, RoleSlots, confirmation_tag, verify_confirmation_tag
from dayward.one_scan import (
    OneScanInvite, OneScanDeposit, OneScanConfirm, OneScanDecline, OneScanLockReceipt,
    OneScanFirstContactMessage, decode_qr,
)
from dayward.envelope import seal_signed_envelope, open_signed_envelope
from dayward.wire import SignedEnvelope


def run(r):
    b = lambda k: b64decode(r[k], validate=True)
    op = r['op']
    if op == 'canonical':
        types = dict(invite=OneScanInvite, deposit=OneScanDeposit, confirm=OneScanConfirm,
                     decline=OneScanDecline, receipt=OneScanLockReceipt)
        return types[r['kind']].from_canonical_bytes(b('payload')).to_canonical_bytes()
    if op in ('tag', 'verify'):
        args = dict(leg=ConfirmationLeg(r['leg']), session_id=r['session'],
            binding_hash=r['hash'], slots=RoleSlots(r['a_did'], b('a_key'), r['b_did'], b('b_key')),
            my_agreement_private_key=b('private'), peer_agreement_public_key=b('peer'))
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
        identity = Identity.from_private_bytes(signing=b('signing'), agreement=b('private'))
        args = dict(signing_private_key=identity.signing_key,
            sender_agreement_private_key=b('private'), recipient_agreement_public_key=b('peer'),
            recipient_did=r['recipient'], pair_id=r['mailbox'])
        if op == 'first_seal':
            return OneScanFirstContactMessage.seal(b('payload'), **args).to_canonical_bytes()
        return seal_signed_envelope(b('payload'), sender_did=identity.did, **args).to_canonical_bytes()
    if op == 'first_open':
        return OneScanFirstContactMessage.from_canonical_bytes(b('payload')).open(
            recipient_agreement_private_key=b('private'), pair_id=r['mailbox'],
            expected_recipient_did=r['recipient'])[0]
    if op == 'open':
        return open_signed_envelope(SignedEnvelope.from_canonical_bytes(b('payload')),
            peer_signing_public_key=b('signing_public'), recipient_agreement_private_key=b('private'),
            sender_agreement_public_key=b('peer'), pair_id=r['mailbox'], expected_recipient_did=r['recipient'])[1]
    raise ValueError('unknown operation')

for line in sys.stdin:
    try:
        result = {'ok': True, 'data': b64encode(run(json.loads(line))).decode()}
    except DaywardError as e:
        result = {'ok': False, 'error': str(e)}
    except Exception as e:
        result = {'ok': False, 'adapter_error': repr(e)}
    print(json.dumps(result), flush=True)
