import * as os from '../../src/one-scan.ts';
import { X25519PrivateKey, X25519PublicKey, type Did } from '../../src/keys.ts';
import { computeTag, verifyTag, type ConnectLeg, type ConfirmationInputs } from '../../src/key-confirmation.ts';
import { fromBase64Url, toBase64Url } from '../../src/internal/bytes.ts';
import { expectEqual, score, type CaseHandler } from '../harness.ts';

export const oneScan: CaseHandler = c => score(c, () => {
  const str = (key: string): string => c[key] as string;
  const bytes = (key: string): Uint8Array => fromBase64Url(str(key));
  const kind = str('kind');
  if (kind === 'first_contact_canonical_encoding') {
    const message = os.decodeFirstContact(bytes('input_json_b64'));
    if (c.expected !== 'reject') expectEqual(toBase64Url(os.encodeFirstContact(message)), c.canonical_bytes_b64, 'canonical');
  } else if (kind.endsWith('_canonical_encoding')) {
    const type = kind.replace('_canonical_encoding', '') as os.OneScanKind;
    const value = os.decodeOneScan(type, bytes('input_json_b64'));
    if (c.expected !== 'reject') expectEqual(toBase64Url(os.encodeOneScan(type, value)), c.canonical_bytes_b64, 'canonical');
  } else if (kind === 'mailbox_derivation') {
    expectEqual(os.oneScanMailbox(bytes('capability_b64')), c.mailbox_id_hex, 'mailbox');
  } else if (kind === 'qr_code') {
    const result = os.decodeOneScanQR(str('qr_text'));
    if (c.expected !== 'reject') {
      expectEqual(toBase64Url(result.rawBytes), c.canonical_bytes_b64, 'raw QR');
      expectEqual(os.encodeOneScanQR(result.invite), c.qr_text, 'encoded QR');
    }
  } else if (kind === 'check_code_digits') {
    expectEqual(os.renderOneScanCheckCode(bytes('material_b64')), c.check_code, 'digits');
  } else if (kind === 'deposit_binding_hash') {
    for (const field of ['wrapper_json_b64', 'reserialized_wrapper_json_b64']) {
      expectEqual(os.depositBindingHash(os.decodeFirstContact(bytes(field))), c.deposit_hash_hex, 'deposit hash');
    }
  } else if (kind === 'key_confirmation') {
    const inputs: ConfirmationInputs = {
      leg: str('leg') as ConnectLeg, sessionId: str('session_id'), bindingHash: str('binding_hash'),
      initiator: { did: str('initiator_did') as Did, agreementPublicKey: X25519PublicKey.fromBytes(bytes('initiator_agreement_public_key_b64')) },
      responder: { did: str('responder_did') as Did, agreementPublicKey: X25519PublicKey.fromBytes(bytes('responder_agreement_public_key_b64')) },
      myAgreementPrivateKey: X25519PrivateKey.fromBytes(bytes('my_agreement_private_key_b64')),
      peerAgreementPublicKey: X25519PublicKey.fromBytes(bytes(c.wrong_peer_agreement_public_key_b64 ? 'wrong_peer_agreement_public_key_b64' : 'peer_agreement_public_key_b64')),
    };
    verifyTag(inputs, bytes('tag_b64'));
    if (c.expected !== 'reject') {
      expectEqual(toBase64Url(computeTag(inputs)), c.tag_b64, 'tag');
      if (c.check_code) expectEqual(os.renderOneScanCheckCode(computeTag(inputs)), c.check_code, 'digits');
    }
  } else { throw new Error(`unhandled one_scan kind ${kind}`); }
});
