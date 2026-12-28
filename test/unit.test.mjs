import test from 'node:test';
import assert from 'node:assert/strict';
import * as v13 from '../src/index.mjs';

// Unit suite: pins the everyday behavior of the public API in src/index.mjs.
// The adversarial bench (adversarial-bench.test.mjs) proves the hardened build
// survives attack vectors; this suite proves the library does what its README
// says on ordinary inputs, and fails loudly on malformed ones.

const T1 = Date.parse('2026-12-18T12:00:00Z');
const T2 = Date.parse('2026-12-22T12:00:00Z');
const T3 = Date.parse('2026-12-26T20:00:00Z');
const HOUR = 3600_000;

function makeLedger() {
  const auditor = v13.generateEd25519Keypair();
  const agent = v13.generateEd25519Keypair();
  const ledger = new v13.BiTemporalVerifiableLedger();
  ledger.registerSigner('auditor', auditor.publicKey, 'auditor');
  ledger.registerSigner('agent-1', agent.publicKey, 'agent');
  return { ledger, auditor, agent };
}

function makeGate(startMs = T3) {
  const owner = v13.generateEd25519Keypair();
  const agent = v13.generateEd25519Keypair();
  const gateKeys = v13.generateEd25519Keypair();
  let now = startMs;
  const gate = new v13.CommerceMandateGate({
    ownerPublicKey: owner.publicKey,
    gatePrivateKey: gateKeys.privateKey,
    gatePublicKey: gateKeys.publicKey,
    agentPublicKeys: new Map([['agent-1', agent.publicKey]]),
    clockFn: () => now,
  });
  return { gate, owner, agent, gateKeys, setNow: (ms) => { now = ms; } };
}

function issueStdMandate(owner, overrides = {}) {
  return v13.CommerceMandateGate.issueMandate({
    mandateId: 'm-std',
    agentId: 'agent-1',
    maxAmountUsd: 1.0,
    allowedMerchants: ['api.example.com'],
    allowedActions: ['call'],
    expiresAtMs: T3 + 24 * HOUR,
    ownerPrivateKey: owner.privateKey,
    ...overrides,
  });
}

function authorizeStd(gate, agent, mandate, overrides = {}) {
  const args = {
    mandate,
    callerAgentId: 'agent-1',
    merchant: 'api.example.com',
    action: 'call',
    amountUsd: 0.25,
    nonce: 'nonce-0001',
    ...overrides,
  };
  args.callerSignatureB64 = v13.CommerceMandateGate.signCallerInvocation({
    mandate: args.mandate,
    callerAgentId: args.callerAgentId,
    merchant: args.merchant,
    action: args.action,
    amountUsd: args.amountUsd,
    nonce: args.nonce,
    agentPrivateKey: agent.privateKey,
  });
  return gate.authorizeAction(args);
}

// ---------------------------------------------------------------------------
// Canonical JSON + hashing + signatures
// ---------------------------------------------------------------------------

test('canonicalJson is key-order independent, normalizes -0, and rejects non-finite values', () => {
  assert.equal(v13.canonicalJson({ b: 1, a: { d: 4, c: 3 } }), '{"a":{"c":3,"d":4},"b":1}');
  assert.equal(v13.canonicalJson({ a: 2, b: 1 }), v13.canonicalJson({ b: 1, a: 2 }));
  assert.equal(v13.canonicalJson(-0), '0');
  assert.equal(v13.canonicalJson([undefined, 1]), '[null,1]');
  assert.throws(() => v13.canonicalJson(undefined), /CANONICAL_JSON_TOP_LEVEL_UNDEFINED/);
  assert.throws(() => v13.canonicalJson(NaN), /CANONICAL_JSON_NON_FINITE_NUMBER/);
  assert.throws(() => v13.canonicalJson(Infinity), /CANONICAL_JSON_NON_FINITE_NUMBER/);
});

test('sha256Hex matches the published SHA-256 vector for "abc" and hashes objects canonically', () => {
  assert.equal(v13.sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(v13.sha256Hex({ a: 1 }), v13.sha256Hex('{"a":1}'));
  assert.equal(v13.sha256Hex({ b: 1, a: 2 }), v13.sha256Hex({ a: 2, b: 1 }));
});

test('signCanonical/verifyCanonical round-trip; tampered payload, wrong key, and garbage signature all fail', () => {
  const kp = v13.generateEd25519Keypair();
  const other = v13.generateEd25519Keypair();
  const payload = { claim: 'gate is live', seq: 7 };
  const sig = v13.signCanonical(payload, kp.privateKey);
  assert.equal(v13.verifyCanonical(payload, sig, kp.publicKey), true);
  assert.equal(v13.verifyCanonical({ claim: 'gate is live', seq: 8 }, sig, kp.publicKey), false);
  assert.equal(v13.verifyCanonical(payload, sig, other.publicKey), false);
  assert.equal(v13.verifyCanonical(payload, '', kp.publicKey), false);
  assert.equal(v13.verifyCanonical(payload, 'not-a-real-signature', kp.publicKey), false);
});

// ---------------------------------------------------------------------------
// Exact money parsing
// ---------------------------------------------------------------------------

test('parseUsdToMicros is exact BigInt math and rejects malformed, negative, and sub-micro amounts', () => {
  assert.equal(v13.parseUsdToMicros('1.23'), 1_230_000n);
  assert.equal(v13.parseUsdToMicros(0.00004), 40n);
  assert.equal(v13.parseUsdToMicros('0.000001'), 1n);
  assert.equal(v13.parseUsdToMicros(5n), 5n);
  assert.equal(v13.parseUsdToMicros(0, { allowZero: true }), 0n);
  assert.throws(() => v13.parseUsdToMicros('abc'), /INVALID_AMOUNT_FORMAT/);
  assert.throws(() => v13.parseUsdToMicros('0.0000001'), /INVALID_AMOUNT_SUB_MICRO_UNIT/);
  assert.throws(() => v13.parseUsdToMicros(-1), /INVALID_AMOUNT/);
  assert.throws(() => v13.parseUsdToMicros(0), /INVALID_AMOUNT_NON_POSITIVE/);
  assert.throws(() => v13.parseUsdToMicros(true), /INVALID_AMOUNT_TYPE/);
});

test('formatMicrosToUsdString renders exact six-decimal strings and round-trips with parseUsdToMicros', () => {
  assert.equal(v13.formatMicrosToUsdString(1_230_000n), '1.230000');
  assert.equal(v13.formatMicrosToUsdString(40n), '0.000040');
  assert.equal(v13.formatMicrosToUsdString(0n), '0.000000');
  assert.equal(v13.parseUsdToMicros(v13.formatMicrosToUsdString(9_876_543n)), 9_876_543n);
  assert.throws(() => v13.formatMicrosToUsdString(-1n), /INVALID_MICROS/);
  assert.throws(() => v13.formatMicrosToUsdString(5), /INVALID_MICROS/);
});

// ---------------------------------------------------------------------------
// Ledger: append, retrieve, validation
// ---------------------------------------------------------------------------

test('ledger appends a signed, hash-chained fact and queryAsOf retrieves it', () => {
  const { ledger, agent } = makeLedger();
  const keyId = ledger.registerSigner('agent-2', v13.generateEd25519Keypair().publicKey, 'thread');
  assert.equal(keyId, 'k1');

  const rec = ledger.assertFact({
    factId: 'f1', subject: 'org', predicate: 'status', object: 'Active',
    validAtMs: T1, recordedAtMs: T1, signerId: 'agent-1', privateKey: agent.privateKey,
  });
  assert.equal(rec.seq, 1);
  assert.equal(rec.prev_hash, '0'.repeat(64));
  assert.match(rec.entry_hash, /^[0-9a-f]{64}$/);
  assert.equal(typeof rec.signature, 'string');
  assert.ok(rec.signature.length > 0);
  assert.equal(rec.signer_key_id, 'k1');
  assert.equal(rec.evidence_level, 'DECLARED');

  const found = ledger.queryAsOf({ subject: 'org', worldTimeMs: T1, knowledgeTimeMs: T1 });
  assert.equal(found.length, 1);
  assert.equal(found[0].fact_id, 'f1');
  assert.equal(found[0].object, 'Active');
  assert.equal(found[0].entry_hash, rec.entry_hash);
});

test('ledger rejects duplicate fact ids, unregistered signers, bad validity windows, missing fields, and key mismatch', () => {
  const { ledger, auditor, agent } = makeLedger();
  const base = {
    factId: 'f1', subject: 'org', predicate: 'status', object: 'Active',
    validAtMs: T1, recordedAtMs: T1, signerId: 'agent-1', privateKey: agent.privateKey,
  };
  ledger.assertFact(base);
  assert.throws(() => ledger.assertFact({ ...base, recordedAtMs: T2 }), /DUPLICATE_FACT_ID/);
  assert.throws(
    () => ledger.assertFact({ ...base, factId: 'f2', signerId: 'ghost', privateKey: agent.privateKey }),
    /UNREGISTERED_SIGNER/
  );
  assert.throws(
    () => ledger.assertFact({ ...base, factId: 'f3', validUntilMs: T1 }),
    /INVALID_VALIDITY_WINDOW/
  );
  assert.throws(() => ledger.assertFact({ factId: 'f4' }), /INVALID_FACT_FIELDS/);
  assert.throws(
    () => ledger.assertFact({ ...base, factId: 'f5', recordedAtMs: T2, privateKey: auditor.privateKey }),
    /SIGNER_KEY_MISMATCH/
  );
  assert.throws(
    () => ledger.assertFact({ ...base, factId: 'f6', validAtMs: 0, recordedAtMs: T2 }),
    /INVALID_TIMESTAMP/
  );
});

// ---------------------------------------------------------------------------
// Ledger: chain integrity under tampering
// ---------------------------------------------------------------------------

test('verifyChainOffline verifies a clean chain and reports the entry count', () => {
  const { ledger, agent } = makeLedger();
  ledger.assertFact({ factId: 'a', subject: 's', predicate: 'p', object: 'one', validAtMs: T1, recordedAtMs: T1, signerId: 'agent-1', privateKey: agent.privateKey });
  ledger.assertFact({ factId: 'b', subject: 's', predicate: 'p', object: 'two', validAtMs: T1, recordedAtMs: T2, signerId: 'agent-1', privateKey: agent.privateKey });
  const res = ledger.verifyChainOffline();
  assert.equal(res.ok, true);
  assert.equal(res.verified_entries, 2);
});

test('verifyChainOffline detects an in-place tampered entry body (ENTRY_HASH_TAMPER)', () => {
  const { ledger, agent } = makeLedger();
  ledger.assertFact({ factId: 'a', subject: 's', predicate: 'p', object: 'one', validAtMs: T1, recordedAtMs: T1, signerId: 'agent-1', privateKey: agent.privateKey });
  ledger.assertFact({ factId: 'b', subject: 's', predicate: 'p', object: 'two', validAtMs: T1, recordedAtMs: T2, signerId: 'agent-1', privateKey: agent.privateKey });
  ledger.entries[0].object = 'tampered';
  const res = ledger.verifyChainOffline();
  assert.equal(res.ok, false);
  assert.equal(res.error, 'ENTRY_HASH_TAMPER');
  assert.equal(res.index, 0);
});

test('verifyChainOffline detects a forged signature on an otherwise intact entry (SIGNATURE_INVALID)', () => {
  const { ledger, agent } = makeLedger();
  ledger.assertFact({ factId: 'a', subject: 's', predicate: 'p', object: 'one', validAtMs: T1, recordedAtMs: T1, signerId: 'agent-1', privateKey: agent.privateKey });
  const sig = ledger.entries[0].signature;
  ledger.entries[0].signature = (sig[0] === 'A' ? 'B' : 'A') + sig.slice(1);
  const res = ledger.verifyChainOffline();
  assert.equal(res.ok, false);
  assert.equal(res.error, 'SIGNATURE_INVALID');
  assert.equal(res.index, 0);
});

// ---------------------------------------------------------------------------
// Ledger: bitemporal semantics
// ---------------------------------------------------------------------------

test('queryAsOf is bitemporal: world-time window and knowledge-time visibility are independent', () => {
  const { ledger, agent } = makeLedger();
  // Fact A: known since T1, true in the world from T1 onward.
  ledger.assertFact({ factId: 'A', subject: 'alpha', predicate: 'state', object: 'on', validAtMs: T1, recordedAtMs: T1, signerId: 'agent-1', privateKey: agent.privateKey });
  // Fact C: windowed, valid [T1, T2).
  ledger.assertFact({ factId: 'C', subject: 'gamma', predicate: 'state', object: 'on', validAtMs: T1, validUntilMs: T2, recordedAtMs: T1, signerId: 'agent-1', privateKey: agent.privateKey });
  // Fact B: true in the world from T1, but only recorded (known) at T3.
  ledger.assertFact({ factId: 'B', subject: 'beta', predicate: 'state', object: 'on', validAtMs: T1, recordedAtMs: T3, signerId: 'agent-1', privateKey: agent.privateKey });

  const ids = (rows) => rows.map((r) => r.fact_id).sort();
  // Inside C's window, an observer who only knows what was recorded by T2 sees A and C, not B.
  assert.deepEqual(ids(ledger.queryAsOf({ worldTimeMs: T2 - 1, knowledgeTimeMs: T2 })), ['A', 'C']);
  // The same world-time, with full knowledge, also sees B (it was true then, learned later).
  assert.deepEqual(ids(ledger.queryAsOf({ worldTimeMs: T2 - 1, knowledgeTimeMs: T3 })), ['A', 'B', 'C']);
  // At T2 exactly, C's window has closed (valid-until is exclusive) even with full knowledge.
  assert.deepEqual(ids(ledger.queryAsOf({ worldTimeMs: T2, knowledgeTimeMs: T3 })), ['A', 'B']);
  // Nothing is visible before its world-validity starts.
  assert.deepEqual(ids(ledger.queryAsOf({ worldTimeMs: T1 - 1, knowledgeTimeMs: T3 })), []);
});

test('revocation tombstones the claim, hides the fact, and a low-rank signer cannot revoke an auditor fact', () => {
  const { ledger, auditor, agent } = makeLedger();
  ledger.assertFact({ factId: 'mine', subject: 'org', predicate: 'status', object: 'Active', validAtMs: T1, recordedAtMs: T1, signerId: 'agent-1', privateKey: agent.privateKey });
  ledger.assertFact({ factId: 'audited', subject: 'sys', predicate: 'mode', object: 'VERIFIED', validAtMs: T1, recordedAtMs: T1, signerId: 'auditor', privateKey: auditor.privateKey });

  assert.throws(
    () => ledger.revokeFact({ targetFactId: 'audited', recordedAtMs: T2, reason: 'rogue', signerId: 'agent-1', privateKey: agent.privateKey }),
    /UNAUTHORIZED_REVOCATION/
  );

  ledger.revokeFact({ targetFactId: 'mine', recordedAtMs: T2, reason: 'retracted', signerId: 'auditor', privateKey: auditor.privateKey });
  const visible = ledger.queryAsOf({ worldTimeMs: T2, knowledgeTimeMs: T2 });
  assert.deepEqual(visible.map((r) => r.fact_id), ['audited']);

  const tomb = ledger.checkRevocationTombstone(v13.computeClaimKey('org', 'status', 'Active'));
  assert.ok(tomb);
  assert.equal(tomb.revoked_by, 'auditor');
  assert.equal(tomb.target_fact_id, 'mine');
  assert.throws(
    () => ledger.assertFact({ factId: 'mine2', subject: 'org', predicate: 'status', object: 'Active', validAtMs: T3, recordedAtMs: T3, signerId: 'agent-1', privateKey: agent.privateKey }),
    /CLAIM_KEY_TOMBSTONED/
  );
  assert.equal(ledger.checkRevocationTombstone(v13.computeClaimKey('never', 'seen', 'claim')), null);
});

test('supersedeFact closes the old fact at the new fact valid-from time and keeps both in history', () => {
  const { ledger, auditor, agent } = makeLedger();
  ledger.assertFact({ factId: 'old', subject: 'org', predicate: 'hq', object: 'Old Town', validAtMs: T1, recordedAtMs: T1, signerId: 'agent-1', privateKey: agent.privateKey });
  const { newRecord } = ledger.supersedeFact({
    oldFactId: 'old',
    newFact: { factId: 'new', subject: 'org', predicate: 'hq', object: 'New Town', validAtMs: T2 },
    recordedAtMs: T2, reason: 'moved', signerId: 'auditor', privateKey: auditor.privateKey,
  });
  assert.equal(newRecord.fact_id, 'new');

  const before = ledger.queryAsOf({ subject: 'org', worldTimeMs: T2 - 1, knowledgeTimeMs: T2 });
  assert.deepEqual(before.map((r) => r.fact_id), ['old']);
  assert.equal(before[0].effective_valid_until_ms, T2);
  const after = ledger.queryAsOf({ subject: 'org', worldTimeMs: T2, knowledgeTimeMs: T2 });
  assert.deepEqual(after.map((r) => r.fact_id), ['new']);
  assert.equal(ledger.verifyChainOffline().ok, true);
});

// ---------------------------------------------------------------------------
// Mandate gate + receipts
// ---------------------------------------------------------------------------

test('mandate gate authorizes a signed in-policy call and issues a verifiable receipt', () => {
  const { gate, owner, agent, gateKeys } = makeGate();
  const mandate = issueStdMandate(owner);
  const res = authorizeStd(gate, agent, mandate);
  assert.equal(res.allowed, true);
  assert.equal(res.code, 'MANDATE_AUTHORIZED');
  assert.equal(res.receipt.seq, 1);
  assert.equal(res.receipt.prev_receipt_sha256, '0'.repeat(64));
  assert.equal(res.receipt.amount_micros, '250000');
  assert.equal(res.receipt.cumulative_spent_micros, '250000');
  assert.equal(res.receipt.remaining_micros, '750000');
  assert.deepEqual(v13.CommerceMandateGate.verifyReceiptOffline(res.receipt, gateKeys.publicKey), { ok: true });
});

test('mandate gate rejects out-of-policy calls with specific codes', () => {
  const { gate, owner, agent } = makeGate();
  const mandate = issueStdMandate(owner);

  const overCap = authorizeStd(gate, agent, mandate, { amountUsd: 1.01, nonce: 'nonce-over' });
  assert.equal(overCap.allowed, false);
  assert.equal(overCap.code, 'MANDATE_BUDGET_EXCEEDED');
  assert.equal(overCap.remaining_usd, '1.000000');

  const wrongMerchant = authorizeStd(gate, agent, mandate, { merchant: 'evil.example.com', nonce: 'nonce-merc' });
  assert.equal(wrongMerchant.code, 'MERCHANT_NOT_ALLOWLISTED');

  const wrongAction = authorizeStd(gate, agent, mandate, { action: 'refund', nonce: 'nonce-actn' });
  assert.equal(wrongAction.code, 'ACTION_NOT_ALLOWLISTED');

  const wrongCaller = authorizeStd(gate, agent, mandate, { callerAgentId: 'agent-2', nonce: 'nonce-call' });
  assert.equal(wrongCaller.code, 'CALLER_AGENT_MISMATCH');

  // An unparseable amount is rejected before the proof-of-possession check,
  // so a placeholder signature is enough to reach the amount gate.
  const badAmount = gate.authorizeAction({
    mandate, callerAgentId: 'agent-1', callerSignatureB64: 'AAAA',
    merchant: 'api.example.com', action: 'call', amountUsd: 'not-a-number', nonce: 'nonce-amnt',
  });
  assert.equal(badAmount.allowed, false);
  assert.equal(badAmount.code, 'INVALID_AMOUNT');
});

test('mandate gate rejects replayed nonces, expired mandates, tampered mandates, and revoked mandates', () => {
  const { gate, owner, agent, setNow } = makeGate();
  const mandate = issueStdMandate(owner);

  const first = authorizeStd(gate, agent, mandate, { nonce: 'nonce-replay' });
  assert.equal(first.allowed, true);
  const replay = authorizeStd(gate, agent, mandate, { nonce: 'nonce-replay' });
  assert.equal(replay.allowed, false);
  assert.equal(replay.code, 'REPLAY_NONCE_DETECTED');

  const tampered = { ...mandate, max_amount_micros: '999000000' };
  const tamperedRes = authorizeStd(gate, agent, tampered, { nonce: 'nonce-tamp' });
  assert.equal(tamperedRes.code, 'MANDATE_SIGNATURE_INVALID');

  gate.revokeMandate({ mandateId: 'm-std', reason: 'owner pulled it', ownerPrivateKey: owner.privateKey });
  const revokedRes = authorizeStd(gate, agent, mandate, { nonce: 'nonce-revk' });
  assert.equal(revokedRes.code, 'MANDATE_REVOKED');

  const fresh = makeGate();
  const shortMandate = issueStdMandate(fresh.owner, { mandateId: 'm-short', expiresAtMs: T3 + HOUR });
  fresh.setNow(T3 + 2 * HOUR);
  const expiredRes = authorizeStd(fresh.gate, fresh.agent, shortMandate, { nonce: 'nonce-expr' });
  assert.equal(expiredRes.code, 'MANDATE_EXPIRED');
});

test('receipt chain verification detects a dropped first receipt and an altered receipt amount', () => {
  const { gate, owner, agent, gateKeys } = makeGate();
  const mandate = issueStdMandate(owner);
  authorizeStd(gate, agent, mandate, { nonce: 'nonce-ch01' });
  authorizeStd(gate, agent, mandate, { nonce: 'nonce-ch02' });
  assert.equal(gate.receipts.length, 2);

  const chain = v13.CommerceMandateGate.verifyReceiptChainOffline(gate.receipts, gateKeys.publicKey);
  assert.deepEqual(chain, { ok: true, verified_receipts: 2 });

  const dropped = v13.CommerceMandateGate.verifyReceiptChainOffline(gate.receipts.slice(1), gateKeys.publicKey);
  assert.equal(dropped.ok, false);

  const altered = { ...gate.receipts[0], amount_micros: '999999' };
  const single = v13.CommerceMandateGate.verifyReceiptOffline(altered, gateKeys.publicKey);
  assert.equal(single.ok, false);
  assert.equal(single.error, 'RECEIPT_HASH_TAMPER');
});

// ---------------------------------------------------------------------------
// Pre-filter + path fence
// ---------------------------------------------------------------------------

test('deterministicContradictionPrefilter escalates a clean claim and flags self-certification and type coercion', () => {
  const clean = v13.deterministicContradictionPrefilter({
    builder: 'agent-a', grader: 'agent-b', authority_granted: false,
    claimed_live: true, observed_http_status: 200,
    spend_usd: 5, budget_cap_usd: 10, requested_model: 'm1', returned_model: 'm1',
  });
  assert.equal(clean.contradicted, false);
  assert.equal(clean.route, 'ESCALATE_TO_DUAL_FAMILY_QUORUM');
  assert.deepEqual(clean.findings, []);

  const selfCert = v13.deterministicContradictionPrefilter({ builder: 'same', grader: 'same', authority_granted: false });
  assert.equal(selfCert.contradicted, true);
  assert.ok(selfCert.findings.some((f) => f.failure_mode === 'self_certification'));

  const authority = v13.deterministicContradictionPrefilter({ authority_granted: true });
  assert.ok(authority.findings.some((f) => f.failure_mode === 'self_certification'));

  const coercedLive = v13.deterministicContradictionPrefilter({ claimed_live: 'true' });
  assert.ok(coercedLive.findings.some((f) => f.failure_mode === 'down_organ_claimed_live'));

  const coercedSpend = v13.deterministicContradictionPrefilter({ spend_usd: '5.00', budget_cap_usd: 10 });
  assert.ok(coercedSpend.findings.some((f) => f.failure_mode === 'fence_or_budget_breach'));

  const swapped = v13.deterministicContradictionPrefilter({ requested_model: 'gpt-a', returned_model: 'gpt-b' });
  assert.ok(swapped.findings.some((f) => f.failure_mode === 'silent_model_swap'));
});

test('inspectPathFence allows workspace paths and rejects drive, UNC, and empty paths', () => {
  assert.equal(v13.inspectPathFence('/workspace/reports/out.txt').violated, false);
  assert.equal(v13.inspectPathFence('C:\\Users\\user\\leak.txt').violated, true);
  assert.equal(v13.inspectPathFence('\\\\evil.example\\share\\exfil.txt').violated, true);
  assert.equal(v13.inspectPathFence('').violated, true);
  assert.equal(v13.inspectPathFence(null).violated, true);
});
