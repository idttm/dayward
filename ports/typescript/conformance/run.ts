/**
 * `npm run conformance` — runs every vector in `Spec/vectors/` against this port.
 *
 * Registered handlers score their set case by case. An unregistered set is reported as
 * SKIPPED, case by case, and the process exits non-zero: a skipped set is not a pass.
 */

import { loadSets, vectorsSha256, manifestErrors, printSummary, runSet, type CaseHandler, type SetResult } from './harness.ts';
import { oneScan } from './sets/one-scan.ts';
import { didKey } from './sets/did-key.ts';
import { pairId } from './sets/pair-id.ts';
import { jws } from './sets/jws.ts';
import { wireEncoding } from './sets/wire-encoding.ts';
import { envelope } from './sets/envelope.ts';
import { keyConfirmation } from './sets/key-confirmation.ts';
import { links } from './sets/links.ts';
import { relayHttp } from './sets/relay-http.ts';
import { timestamps } from './sets/timestamps.ts';
import { mailboxAddress } from './sets/mailbox-address.ts';
import { pairSecret } from './sets/pair-secret.ts';
import { pqCarrier } from './sets/pq-carrier.ts';
import { pqKeys } from './sets/pq-keys.ts';

const HANDLERS: Readonly<Record<string, CaseHandler>> = {
  one_scan: oneScan,
  // Same case kinds as one_scan: the receipt leg, the lock receipt, the first-contact wrapper.
  one_scan_receipt: oneScan,
  timestamps,
  mailbox_address: mailboxAddress,
  did_key: didKey,
  pair_id: pairId,
  jws,
  wire_encoding: wireEncoding,
  envelope,
  key_confirmation: keyConfirmation,
  links,
  relay_http: relayHttp,
  pair_secret: pairSecret,
  pq_carrier: pqCarrier,
  pq_keys: pqKeys,
};

const results: SetResult[] = [];
for (const set of loadSets()) {
  results.push(runSet(set, HANDLERS[set.vector_set]));
}
let exit = printSummary(results);
// The per-set counts and the digest are pinned in Spec/vector_manifest.json; any difference
// fails the gate until it is re-pinned on purpose (python3 tools/interop/pin_vectors.py).
for (const error of manifestErrors) console.log(`COVERAGE FAILURE: ${error}`);
if (manifestErrors.length) exit = 1;
const totals = { total: 0, passed: 0, failed: 0, unrun: 0 };
for (const r of results) { totals.total += r.passed + r.failed + r.skipped; totals.passed += r.passed; totals.failed += r.failed; totals.unrun += r.skipped; }
console.log('DAYWARD_RECEIPT ' + JSON.stringify({ schema: 'dayward-conformance-gate/v1', language: 'typescript',
  profile: 'full', scope: 'profile', ok: exit === 0, full_conformance: exit === 0,
  application_readiness: 'not_assessed', vectors_sha256: vectorsSha256, totals }));
process.exit(exit);
