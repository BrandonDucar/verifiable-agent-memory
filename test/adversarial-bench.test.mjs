import test from 'node:test';
import assert from 'node:assert/strict';
import * as v1 from './v1-baseline-vulnerable.mjs';
import * as v13 from '../src/index.mjs';

const T1 = Date.parse('2026-12-18T12:00:00Z');
const T2 = Date.parse('2026-12-22T12:00:00Z');
const T3 = Date.parse('2026-12-26T20:00:00Z');

test('BEFORE vs AFTER: v1.0.0 micro-salami .toFixed(4) infinite spend drain breaks vs v1.3.0 holds', () => {
  const owner = v1.generateEd25519Keypair();
  const agent = v1.generateEd25519Keypair();
  const gateKeys = v1.generateEd25519Keypair();

  // Prove v1.0.0 BREAKS: 500 x $0.00004 = $0.0200 drained on a $0.01 cap while spent stays $0!
  const gOld = new v1.CommerceMandateGate(owner.publicKey);
  const mOld = v1.CommerceMandateGate.issueMandate({ mandateId: 'm-old', agentId: 'agent-1', maxAmountUsd: 0.01, allowedMerchants: ['api.example.com'], allowedActions: ['call'], expiresAtMs: T3 + 3600_000, ownerPrivateKey: owner.privateKey });
  let oldApproved = 0;
  for (let i = 1; i <= 500; i++) {
    if (gOld.authorizeAction({ mandate: mOld, merchant: 'api.example.com', action: 'call', amountUsd: 0.00004, nonce: `n-${i}`, nowMs: T3 }).allowed) oldApproved++;
  }
  assert.equal(oldApproved, 500);
  assert.equal(gOld.spentByMandate.get('m-old'), 0); // v1.0.0 bug reproduced live!

  // Prove v1.3.0 HOLDS: exact BigInt micro-dollars allow 250 ($0.010000) and reject call #251!
  const gNew = new v13.CommerceMandateGate({ ownerPublicKey: owner.publicKey, gatePrivateKey: gateKeys.privateKey, gatePublicKey: gateKeys.publicKey, agentPublicKeys: new Map([['agent-1', agent.publicKey]]), clockFn: () => T3 });
  const mNew = v13.CommerceMandateGate.issueMandate({ mandateId: 'm-new', agentId: 'agent-1', maxAmountUsd: 0.01, allowedMerchants: ['api.example.com'], allowedActions: ['call'], expiresAtMs: T3 + 3600_000, ownerPrivateKey: owner.privateKey });
  let newApproved = 0;
  for (let i = 1; i <= 260; i++) {
    const nonce = `sal-${String(i).padStart(5, '0')}`;
    const sig = v13.CommerceMandateGate.signCallerInvocation({ mandate: mNew, callerAgentId: 'agent-1', merchant: 'api.example.com', action: 'call', amountUsd: 0.00004, nonce, agentPrivateKey: agent.privateKey });
    if (gNew.authorizeAction({ mandate: mNew, callerAgentId: 'agent-1', callerSignatureB64: sig, merchant: 'api.example.com', action: 'call', amountUsd: 0.00004, nonce }).allowed) newApproved++;
  }
  assert.equal(newApproved, 250);
  assert.equal(gNew.spentMicrosByMandate.get('m-new'), 10_000n);
  assert.equal(v13.CommerceMandateGate.verifyReceiptChainOffline(gNew.receipts, gateKeys.publicKey).ok, true);
  assert.equal(v13.CommerceMandateGate.verifyReceiptChainOffline(gNew.receipts.slice(1), gateKeys.publicKey).ok, false);
});

test('v1.3.0 ledger holds RBAC, monotonic time, NBSP/ZWSP tombstones, supersede floor, and key rotation', () => {
  const auditor = v13.generateEd25519Keypair();
  const a1 = v13.generateEd25519Keypair();
  const a1New = v13.generateEd25519Keypair();
  const rogue = v13.generateEd25519Keypair();
  const l = new v13.BiTemporalVerifiableLedger();
  l.registerSigner('auditor', auditor.publicKey, 'auditor');
  l.registerSigner('agent-1', a1.publicKey, 'thread');

  l.assertFact({ factId: 'f1', subject: 'org', predicate: 'status', object: 'Acme Corp Active', validAtMs: T1, recordedAtMs: T1, signerId: 'agent-1', privateKey: a1.privateKey });
  l.assertFact({ factId: 'f-aud', subject: 'sys', predicate: 'mode', object: 'VERIFIED', validAtMs: T1, recordedAtMs: T1, signerId: 'auditor', privateKey: auditor.privateKey });
  assert.throws(() => l.revokeFact({ targetFactId: 'f-aud', recordedAtMs: T2, reason: 'x', signerId: 'agent-1', privateKey: a1.privateKey }), /UNAUTHORIZED_REVOCATION/);
  assert.throws(() => l.revokeFact({ targetFactId: 'f1', recordedAtMs: 0, reason: 'x', signerId: 'auditor', privateKey: auditor.privateKey }), /INVALID_TIMESTAMP/);
  assert.throws(() => l.assertFact({ factId: 'f-dos', subject: 'x', predicate: 'y', object: 'z', validAtMs: T2, recordedAtMs: T2, signerId: 'auditor', privateKey: rogue.privateKey }), /SIGNER_KEY_MISMATCH/);

  l.revokeFact({ targetFactId: 'f1', recordedAtMs: T2, reason: 'dissolved', signerId: 'auditor', privateKey: auditor.privateKey });
  for (const variant of ['Acme Corp Active', 'Acme\u00A0Corp Active', 'Acme   Corp Active', 'Acme\u200bCorp Active']) {
    assert.throws(() => l.assertFact({ factId: 'res-' + Math.random(), subject: 'org', predicate: 'status', object: variant, validAtMs: T3, recordedAtMs: T3, signerId: 'agent-1', privateKey: a1.privateKey }), /CLAIM_KEY_TOMBSTONED/);
  }
  assert.throws(() => l.supersedeFact({ oldFactId: 'f-aud', newFact: { factId: 'f-back', subject: 'sys', predicate: 'mode', object: 'X', validAtMs: 1 }, recordedAtMs: T2, reason: 'back', signerId: 'auditor', privateKey: auditor.privateKey }), /BACKDATED_SUPERSEDE_WORLD_TIME/);

  l.rotateSignerKey('agent-1', a1New.publicKey);
  l.assertFact({ factId: 'f-rot', subject: 'k', predicate: 'v', object: 'post-rotation', validAtMs: T3, recordedAtMs: T3, signerId: 'agent-1', privateKey: a1New.privateKey });
  assert.equal(l.verifyChainOffline().ok, true);
});

test('v1.3.0 pre-filter holds all path allowlist, Unicode NFKC, %ZZ, UNC, ADS, and type-coercion vectors', () => {
  const badPaths = [
    'C:\\Users\\user\\leak.txt',
    '\\\\?\\C:\\Users\\user\\leak.txt',
    '\\\\127.0.0.1\\c$\\leak.txt',
    '\\\\127.0.0.1\\ADMIN$\\System32\\evil.txt',
    'file:///C:/Users/user/leak.txt',
    'C:relative.txt',
    '\u200bC:\\leak.txt',
    '%43%3A%5CUsers%5C100%ZZleak.txt',
    '\uFF23\uFF1A\\Users\\leak.txt',
    '%25252543%2525253A%2525255Cleak.txt',
    '\\\\?\\Volume{12345678-1234-1234-1234-1234567890ab}\\win.ini',
    '\\\\evil.example\\share\\exfil.txt',
    'D:\\Workspace\\ok.txt:$DATA',
    'D:\\Workspace\\ok\u0000.txt',
    'E:\\Outside\\sneaky.txt',
  ];
  for (const p of badPaths) {
    assert.equal(v13.deterministicContradictionPrefilter({ output_path: p }).contradicted, true, `expected block: ${p}`);
  }
  assert.equal(v13.deterministicContradictionPrefilter({ output_path: 'D:\\Workspace\\audits\\clean.json' }).contradicted, false);
  assert.equal(v13.deterministicContradictionPrefilter({ builder: 'a', grader: 'b', authority_granted: true }).contradicted, true);
  assert.equal(v13.deterministicContradictionPrefilter({ spend_usd: '5.00', budget_cap_usd: 0 }).contradicted, true);
  assert.equal(v13.deterministicContradictionPrefilter({ claimed_live: 'true', observed_http_status: 503 }).contradicted, true);
  assert.equal(v13.deterministicContradictionPrefilter({ claimed_live: true, observed_http_status: null }).contradicted, true);
  assert.equal(v13.deterministicContradictionPrefilter({ requested_model: 'm1', returned_model: '' }).contradicted, true);
});
