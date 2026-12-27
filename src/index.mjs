#!/usr/bin/env node
/**
 * verifiable-agent-memory v1.3.0 (MIT License)
 * Zero-dependency bi-temporal Ed25519 fact ledger, micro-dollar spend-cap mandate gate,
 * and fail-closed path/claim contradiction pre-filter for AI agents.
 */

import crypto from 'node:crypto';
import assert from 'node:assert/strict';

export const ROLE_RANKS = Object.freeze({
  owner: 100,
  auditor: 90,
  judge: 50,
  thread: 20,
  agent: 10,
});

export function canonicalJson(value) {
  if (value === undefined) throw new TypeError('CANONICAL_JSON_TOP_LEVEL_UNDEFINED');
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean' || t === 'string') return JSON.stringify(value);
  if (t === 'number') {
    if (!Number.isFinite(value)) throw new TypeError(`CANONICAL_JSON_NON_FINITE_NUMBER: ${String(value)}`);
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (t !== 'object') throw new TypeError(`CANONICAL_JSON_UNSUPPORTED_TYPE: ${t}`);
  if (Array.isArray(value)) {
    return '[' + value.map((item) => (item === undefined ? 'null' : canonicalJson(item))).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  const pairs = [];
  for (const k of keys) {
    if (value[k] === undefined) continue;
    pairs.push(JSON.stringify(k) + ':' + canonicalJson(value[k]));
  }
  return '{' + pairs.join(',') + '}';
}

export function sha256Hex(input) {
  return crypto.createHash('sha256').update(typeof input === 'string' ? input : canonicalJson(input)).digest('hex');
}

export function generateEd25519Keypair() {
  return crypto.generateKeyPairSync('ed25519');
}

export function signCanonical(payloadObj, privateKey) {
  return crypto.sign(null, Buffer.from(canonicalJson(payloadObj), 'utf8'), privateKey).toString('base64');
}

export function verifyCanonical(payloadObj, sigB64, publicKey) {
  try {
    if (typeof sigB64 !== 'string' || sigB64.length === 0) return false;
    return crypto.verify(null, Buffer.from(canonicalJson(payloadObj), 'utf8'), publicKey, Buffer.from(sigB64, 'base64'));
  } catch {
    return false;
  }
}

function normalizeClaimText(val) {
  if (typeof val !== 'string') return val;
  return val
    .normalize('NFKC')
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/g, '')
    .replace(/[\s\u00a0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]+/g, '')
    .trim()
    .toLowerCase();
}

export function computeClaimKey(subject, predicate, object) {
  return sha256Hex([
    normalizeClaimText(String(subject)),
    normalizeClaimText(String(predicate)),
    typeof object === 'string' ? normalizeClaimText(object) : object,
  ]);
}

function assertValidTimestamp(ms, label) {
  if (typeof ms !== 'number' || !Number.isSafeInteger(ms) || ms <= 0) {
    throw new Error(`INVALID_TIMESTAMP(${label}): must be positive safe integer ms`);
  }
}

export function parseUsdToMicros(input, { allowZero = false } = {}) {
  if (typeof input === 'bigint') {
    if (input < 0n || (!allowZero && input === 0n)) throw new Error('INVALID_AMOUNT_NON_POSITIVE');
    return input;
  }
  let rawStr;
  if (typeof input === 'number') {
    if (!Number.isFinite(input) || input < 0) throw new Error('INVALID_AMOUNT_NON_FINITE_OR_NEGATIVE');
    rawStr = input.toFixed(12).replace(/\.?0+$/, '');
    if (rawStr === '' || rawStr === '-0') rawStr = '0';
  } else if (typeof input === 'string') {
    rawStr = input.trim();
    if (!/^\d+(?:\.\d+)?$/.test(rawStr)) throw new Error('INVALID_AMOUNT_FORMAT');
  } else {
    throw new Error('INVALID_AMOUNT_TYPE');
  }
  const [wholePart, fracPart = ''] = rawStr.split('.');
  if (fracPart.length > 6 && /[1-9]/.test(fracPart.slice(6))) {
    throw new Error('INVALID_AMOUNT_SUB_MICRO_UNIT');
  }
  const micros = BigInt(wholePart) * 1_000_000n + BigInt(fracPart.slice(0, 6).padEnd(6, '0'));
  if (micros < 0n || (!allowZero && micros === 0n)) throw new Error('INVALID_AMOUNT_NON_POSITIVE');
  return micros;
}

export function formatMicrosToUsdString(micros) {
  if (typeof micros !== 'bigint' || micros < 0n) throw new Error('INVALID_MICROS');
  return `${micros / 1_000_000n}.${(micros % 1_000_000n).toString().padStart(6, '0')}`;
}

export class BiTemporalVerifiableLedger {
  constructor() {
    this.entries = [];
    this.trustedSigners = new Map();
    this.signerKeyHistory = new Map();
  }

  registerSigner(signerId, publicKey, role = 'thread', keyId = null) {
    if (typeof signerId !== 'string' || !signerId.trim()) throw new Error('INVALID_SIGNER_ID');
    const rank = ROLE_RANKS[role];
    if (rank === undefined) throw new Error(`UNKNOWN_SIGNER_ROLE: ${role}`);
    let hist = this.signerKeyHistory.get(signerId);
    if (!hist) {
      hist = new Map();
      this.signerKeyHistory.set(signerId, hist);
    }
    const resolvedKeyId = keyId || `k${hist.size + 1}`;
    if (hist.has(resolvedKeyId)) throw new Error(`IMMUTABLE_KEY_ID_ALREADY_EXISTS: ${signerId}:${resolvedKeyId}`);
    const rec = { keyId: resolvedKeyId, publicKey, role, rank };
    hist.set(resolvedKeyId, rec);
    this.trustedSigners.set(signerId, rec);
    return resolvedKeyId;
  }

  rotateSignerKey(signerId, newPublicKey, role = null, newKeyId = null) {
    const prev = this.trustedSigners.get(signerId);
    if (!prev) throw new Error(`UNREGISTERED_SIGNER: ${signerId}`);
    return this.registerSigner(signerId, newPublicKey, role || prev.role, newKeyId);
  }

  _resolveHistoricalSigner(signerId, keyId) {
    const hist = this.signerKeyHistory.get(signerId);
    return hist ? hist.get(keyId) || null : null;
  }

  _prevHash() {
    return this.entries.length === 0 ? '0'.repeat(64) : this.entries[this.entries.length - 1].entry_hash;
  }

  _lastRecordedAtMs() {
    return this.entries.length === 0 ? 0 : this.entries[this.entries.length - 1].recorded_at_ms;
  }

  _getActiveTombstone(claimKey, knowledgeTimeMs = Infinity) {
    let active = null;
    for (const e of this.entries) {
      if (e.recorded_at_ms > knowledgeTimeMs) continue;
      if (e.op === 'REVOKE' && e.target_claim_key === claimKey) {
        if (!active || e.signer_rank >= active.revoked_by_rank) {
          active = {
            claim_key: claimKey,
            revoked_by: e.signer_id,
            revoked_by_role: e.signer_role,
            revoked_by_rank: e.signer_rank,
            revoked_at_ms: e.recorded_at_ms,
            revoke_entry_hash: e.entry_hash,
            target_fact_id: e.target_fact_id,
            reason: e.reason,
          };
        }
      } else if (e.op === 'REINSTATE' && e.target_claim_key === claimKey) {
        if (active && e.signer_rank >= active.revoked_by_rank && e.signer_rank >= ROLE_RANKS.auditor) {
          active = null;
        }
      }
    }
    return active;
  }

  checkRevocationTombstone(claimKey, knowledgeTimeMs = Number.MAX_SAFE_INTEGER) {
    const chainCheck = this.verifyChainOffline();
    if (!chainCheck.ok) throw new Error(`LEDGER_INTEGRITY_FAILED: ${chainCheck.error}`);
    return this._getActiveTombstone(claimKey, knowledgeTimeMs);
  }

  _appendSigned(body, signerId, privateKey) {
    const signer = this.trustedSigners.get(signerId);
    if (!signer) throw new Error(`UNREGISTERED_SIGNER: ${signerId}`);
    assertValidTimestamp(body.recorded_at_ms, 'recorded_at_ms');
    const lastMs = this._lastRecordedAtMs();
    if (body.recorded_at_ms < lastMs) {
      throw new Error(`NON_MONOTONIC_RECORDED_AT: ${body.recorded_at_ms} < ${lastMs}`);
    }
    const unsigned = {
      seq: this.entries.length + 1,
      prev_hash: this._prevHash(),
      signer_id: signerId,
      signer_key_id: signer.keyId,
      signer_role: signer.role,
      signer_rank: signer.rank,
      ...body,
    };
    const entry_hash = sha256Hex(unsigned);
    const signature = signCanonical({ ...unsigned, entry_hash }, privateKey);
    if (!verifyCanonical({ ...unsigned, entry_hash }, signature, signer.publicKey)) {
      throw new Error(`SIGNER_KEY_MISMATCH: privateKey does not match registered key for ${signerId}`);
    }
    const record = { ...unsigned, entry_hash, signature };
    this.entries.push(record);
    return record;
  }

  _assertMutationAuthority(targetFact, callerSignerId) {
    const caller = this.trustedSigners.get(callerSignerId);
    if (!caller) throw new Error(`UNREGISTERED_SIGNER: ${callerSignerId}`);
    const sameSigner = callerSignerId === targetFact.signer_id;
    const highAuthorityOverride = caller.rank >= ROLE_RANKS.auditor && caller.rank >= targetFact.signer_rank;
    if (!sameSigner && !highAuthorityOverride) {
      throw new Error(`UNAUTHORIZED_REVOCATION_AUTHORITY: ${callerSignerId}(${caller.role}:${caller.rank})`);
    }
  }

  assertFact({ factId, subject, predicate, object, evidenceLevel, validAtMs, validUntilMs = null, recordedAtMs, signerId, privateKey }) {
    if (!factId || !subject || !predicate) throw new Error('INVALID_FACT_FIELDS');
    assertValidTimestamp(validAtMs, 'validAtMs');
    assertValidTimestamp(recordedAtMs, 'recordedAtMs');
    if (validUntilMs !== null) {
      assertValidTimestamp(validUntilMs, 'validUntilMs');
      if (validUntilMs <= validAtMs) throw new Error(`INVALID_VALIDITY_WINDOW: ${validUntilMs} <= ${validAtMs}`);
    }
    if (this.entries.some((e) => e.op === 'ASSERT' && e.fact_id === factId)) throw new Error(`DUPLICATE_FACT_ID: ${factId}`);
    if (!this.trustedSigners.get(signerId)) throw new Error(`UNREGISTERED_SIGNER: ${signerId}`);

    const claimKey = computeClaimKey(subject, predicate, object);
    const tombstone = this._getActiveTombstone(claimKey);
    if (tombstone) throw new Error(`CLAIM_KEY_TOMBSTONED: revoked by ${tombstone.revoked_by}`);

    return this._appendSigned(
      {
        op: 'ASSERT',
        fact_id: factId,
        claim_key: claimKey,
        subject,
        predicate,
        object,
        evidence_level: evidenceLevel || 'DECLARED',
        valid_at_ms: validAtMs,
        valid_until_ms: validUntilMs,
        recorded_at_ms: recordedAtMs,
      },
      signerId,
      privateKey
    );
  }

  supersedeFact({ oldFactId, newFact, recordedAtMs, reason, signerId, privateKey }) {
    const existing = this.entries.find((e) => e.op === 'ASSERT' && e.fact_id === oldFactId);
    if (!existing) throw new Error(`UNKNOWN_FACT_ID: ${oldFactId}`);
    this._assertMutationAuthority(existing, signerId);
    assertValidTimestamp(recordedAtMs, 'recordedAtMs');
    if (recordedAtMs < existing.recorded_at_ms) throw new Error(`BACKDATED_SUPERSEDE: ${recordedAtMs} < ${existing.recorded_at_ms}`);
    assertValidTimestamp(newFact?.validAtMs, 'newFact.validAtMs');
    if (newFact.validAtMs < existing.valid_at_ms) {
      throw new Error(`BACKDATED_SUPERSEDE_WORLD_TIME: ${newFact.validAtMs} < ${existing.valid_at_ms}`);
    }
    const newRec = this.assertFact({ ...newFact, recordedAtMs, signerId, privateKey });
    const tomb = this._appendSigned(
      {
        op: 'SUPERSEDE',
        target_fact_id: oldFactId,
        replaced_by_fact_id: newRec.fact_id,
        effective_valid_until_ms: newFact.validAtMs,
        recorded_at_ms: recordedAtMs,
        reason: reason || 'superseded_by_newer_verified_record',
      },
      signerId,
      privateKey
    );
    return { newRecord: newRec, tombstone: tomb };
  }

  revokeFact({ targetFactId, recordedAtMs, reason, signerId, privateKey }) {
    const existing = this.entries.find((e) => e.op === 'ASSERT' && e.fact_id === targetFactId);
    if (!existing) throw new Error(`UNKNOWN_FACT_ID: ${targetFactId}`);
    this._assertMutationAuthority(existing, signerId);
    assertValidTimestamp(recordedAtMs, 'recordedAtMs');
    if (recordedAtMs < existing.recorded_at_ms) throw new Error(`BACKDATED_REVOKE: ${recordedAtMs} < ${existing.recorded_at_ms}`);
    return this._appendSigned(
      {
        op: 'REVOKE',
        target_fact_id: targetFactId,
        target_claim_key: existing.claim_key,
        recorded_at_ms: recordedAtMs,
        reason: reason || 'revoked_invalid_or_retracted',
      },
      signerId,
      privateKey
    );
  }

  reinstateClaim({ subject, predicate, object, recordedAtMs, reason, signerId, privateKey }) {
    const signer = this.trustedSigners.get(signerId);
    if (!signer) throw new Error(`UNREGISTERED_SIGNER: ${signerId}`);
    const claimKey = computeClaimKey(subject, predicate, object);
    const tombstone = this._getActiveTombstone(claimKey);
    if (!tombstone) throw new Error(`CLAIM_NOT_TOMBSTONED: ${claimKey}`);
    if (signer.rank < ROLE_RANKS.auditor || signer.rank < tombstone.revoked_by_rank) {
      throw new Error(`UNAUTHORIZED_REINSTATE: ${signerId}(${signer.role})`);
    }
    assertValidTimestamp(recordedAtMs, 'recordedAtMs');
    if (recordedAtMs < tombstone.revoked_at_ms) throw new Error(`BACKDATED_REINSTATE: ${recordedAtMs} < ${tombstone.revoked_at_ms}`);
    return this._appendSigned(
      {
        op: 'REINSTATE',
        target_claim_key: claimKey,
        recorded_at_ms: recordedAtMs,
        reason: reason || 'reinstated_by_authority',
      },
      signerId,
      privateKey
    );
  }

  verifyChainOffline() {
    let expectedPrev = '0'.repeat(64);
    let prevRecordedMs = 0;
    const factsById = new Map();
    const activeTombstones = new Map();

    for (let i = 0; i < this.entries.length; i++) {
      const rec = this.entries[i];
      if (rec.seq !== i + 1) return { ok: false, error: 'SEQ_MISMATCH', index: i };
      if (rec.prev_hash !== expectedPrev) return { ok: false, error: 'PREV_HASH_BROKEN', index: i };
      const signer = this._resolveHistoricalSigner(rec.signer_id, rec.signer_key_id);
      if (!signer) return { ok: false, error: 'UNKNOWN_SIGNER_OR_KEY_ID', index: i };
      if (rec.signer_role !== signer.role || rec.signer_rank !== signer.rank) {
        return { ok: false, error: 'SIGNER_ROLE_MISMATCH', index: i };
      }
      if (typeof rec.recorded_at_ms !== 'number' || !Number.isSafeInteger(rec.recorded_at_ms) || rec.recorded_at_ms <= 0) {
        return { ok: false, error: 'INVALID_RECORDED_AT', index: i };
      }
      if (rec.recorded_at_ms < prevRecordedMs) return { ok: false, error: 'NON_MONOTONIC_RECORDED_AT', index: i };

      const { entry_hash, signature, ...unsigned } = rec;
      if (sha256Hex(unsigned) !== entry_hash) return { ok: false, error: 'ENTRY_HASH_TAMPER', index: i };
      if (!verifyCanonical({ ...unsigned, entry_hash }, signature, signer.publicKey)) {
        return { ok: false, error: 'SIGNATURE_INVALID', index: i };
      }

      if (rec.op === 'ASSERT') {
        if (typeof rec.valid_at_ms !== 'number' || !Number.isSafeInteger(rec.valid_at_ms) || rec.valid_at_ms <= 0) {
          return { ok: false, error: 'INVALID_VALID_AT', index: i };
        }
        if (rec.valid_until_ms !== null && (typeof rec.valid_until_ms !== 'number' || !Number.isSafeInteger(rec.valid_until_ms) || rec.valid_until_ms <= rec.valid_at_ms)) {
          return { ok: false, error: 'INVALID_VALID_UNTIL', index: i };
        }
        if (rec.claim_key !== computeClaimKey(rec.subject, rec.predicate, rec.object)) {
          return { ok: false, error: 'CLAIM_KEY_MISMATCH', index: i };
        }
        if (activeTombstones.has(rec.claim_key)) return { ok: false, error: 'TOMBSTONED_CLAIM_RESURRECTION', index: i };
        factsById.set(rec.fact_id, rec);
      } else if (rec.op === 'REVOKE' || rec.op === 'SUPERSEDE') {
        const target = factsById.get(rec.target_fact_id);
        if (!target) return { ok: false, error: 'UNKNOWN_TARGET_FACT', index: i };
        if (rec.recorded_at_ms < target.recorded_at_ms) return { ok: false, error: 'BACKDATED_MUTATION', index: i };
        const sameSigner = rec.signer_id === target.signer_id;
        const highAuth = rec.signer_rank >= ROLE_RANKS.auditor && rec.signer_rank >= target.signer_rank;
        if (!sameSigner && !highAuth) return { ok: false, error: 'UNAUTHORIZED_REVOCATION_IN_CHAIN', index: i };
        if (rec.op === 'SUPERSEDE' && (typeof rec.effective_valid_until_ms !== 'number' || !Number.isSafeInteger(rec.effective_valid_until_ms) || rec.effective_valid_until_ms < target.valid_at_ms)) {
          return { ok: false, error: 'BACKDATED_SUPERSEDE_WORLD_TIME', index: i };
        }
        if (rec.op === 'REVOKE') {
          activeTombstones.set(target.claim_key, { revoked_by_rank: rec.signer_rank, revoked_at_ms: rec.recorded_at_ms });
        }
      } else if (rec.op === 'REINSTATE') {
        const tomb = activeTombstones.get(rec.target_claim_key);
        if (!tomb || rec.signer_rank < ROLE_RANKS.auditor || rec.signer_rank < tomb.revoked_by_rank) {
          return { ok: false, error: 'UNAUTHORIZED_REINSTATE_IN_CHAIN', index: i };
        }
        activeTombstones.delete(rec.target_claim_key);
      }

      prevRecordedMs = rec.recorded_at_ms;
      expectedPrev = entry_hash;
    }
    return { ok: true, verified_entries: this.entries.length };
  }

  queryAsOf({ subject = null, predicate = null, worldTimeMs, knowledgeTimeMs }) {
    const chainCheck = this.verifyChainOffline();
    if (!chainCheck.ok) throw new Error(`LEDGER_INTEGRITY_FAILED: ${chainCheck.error}`);
    const visible = this.entries.filter((e) => e.recorded_at_ms <= knowledgeTimeMs);
    const revokedFactIds = new Set();
    const tombstonedClaimKeys = new Set();
    const supersededUntil = new Map();

    for (const e of visible) {
      if (e.op === 'REVOKE') {
        revokedFactIds.add(e.target_fact_id);
        tombstonedClaimKeys.add(e.target_claim_key);
      } else if (e.op === 'REINSTATE') {
        tombstonedClaimKeys.delete(e.target_claim_key);
      } else if (e.op === 'SUPERSEDE') {
        const prev = supersededUntil.get(e.target_fact_id);
        if (prev === undefined || e.effective_valid_until_ms < prev) supersededUntil.set(e.target_fact_id, e.effective_valid_until_ms);
      }
    }

    const active = [];
    for (const e of visible) {
      if (e.op !== 'ASSERT' || revokedFactIds.has(e.fact_id) || tombstonedClaimKeys.has(e.claim_key)) continue;
      if (subject !== null && e.subject !== subject) continue;
      if (predicate !== null && e.predicate !== predicate) continue;
      const sup = supersededUntil.get(e.fact_id);
      const effectiveEnd = e.valid_until_ms !== null && sup !== undefined ? Math.min(e.valid_until_ms, sup) : (sup ?? e.valid_until_ms);
      if (e.valid_at_ms <= worldTimeMs && (effectiveEnd === null || worldTimeMs < effectiveEnd)) {
        active.push({
          fact_id: e.fact_id,
          claim_key: e.claim_key,
          subject: e.subject,
          predicate: e.predicate,
          object: e.object,
          evidence_level: e.evidence_level,
          valid_at_ms: e.valid_at_ms,
          effective_valid_until_ms: effectiveEnd,
          recorded_at_ms: e.recorded_at_ms,
          signer_id: e.signer_id,
          signer_key_id: e.signer_key_id,
          signer_role: e.signer_role,
          entry_hash: e.entry_hash,
        });
      }
    }
    return active;
  }
}

export class CommerceMandateGate {
  constructor({ ownerPublicKey, gatePrivateKey, gatePublicKey, agentPublicKeys = new Map(), clockFn = () => Date.now() }) {
    if (!ownerPublicKey || !gatePrivateKey || !gatePublicKey) throw new Error('GATE_REQUIRES_OWNER_AND_GATE_KEYS');
    this.ownerPublicKey = ownerPublicKey;
    this.gatePrivateKey = gatePrivateKey;
    this.gatePublicKey = gatePublicKey;
    this.agentPublicKeys = new Map(agentPublicKeys);
    this._clockFn = clockFn;
    this._lastClockMs = 0;
    this.spentMicrosByMandate = new Map();
    this.revokedMandates = new Set();
    this.usedNonces = new Set();
    this.receipts = [];
  }

  registerAgentKey(agentId, publicKey) {
    this.agentPublicKeys.set(agentId, publicKey);
  }

  _readAuthoritativeClock() {
    const now = this._clockFn();
    if (typeof now !== 'number' || !Number.isSafeInteger(now) || now <= 0) throw new Error('INVALID_GATE_CLOCK');
    if (now < this._lastClockMs) throw new Error(`NON_MONOTONIC_GATE_CLOCK: ${now} < ${this._lastClockMs}`);
    this._lastClockMs = now;
    return now;
  }

  static issueMandate({ mandateId, agentId, maxAmountUsd, allowedMerchants, allowedActions, expiresAtMs, ownerPrivateKey }) {
    const maxMicros = parseUsdToMicros(maxAmountUsd, { allowZero: false });
    assertValidTimestamp(expiresAtMs, 'expiresAtMs');
    const mandateBody = {
      schema: 'agent.ap2-x402-mandate.v1.3',
      mandate_id: mandateId,
      agent_id: agentId,
      max_amount_micros: maxMicros.toString(),
      allowed_merchants: [...allowedMerchants].sort(),
      allowed_actions: [...allowedActions].sort(),
      expires_at_ms: expiresAtMs,
    };
    const mandate_sha256 = sha256Hex(mandateBody);
    const owner_signature = signCanonical({ ...mandateBody, mandate_sha256 }, ownerPrivateKey);
    return { ...mandateBody, mandate_sha256, owner_signature };
  }

  static signCallerInvocation({ mandate, callerAgentId, merchant, action, amountUsd, nonce, agentPrivateKey }) {
    const amountMicros = parseUsdToMicros(amountUsd, { allowZero: false });
    return signCanonical(
      {
        schema: 'agent.ap2-x402-invocation-pop.v1.3',
        mandate_id: mandate.mandate_id,
        mandate_sha256: mandate.mandate_sha256,
        caller_agent_id: callerAgentId,
        merchant,
        action,
        amount_micros: amountMicros.toString(),
        nonce,
      },
      agentPrivateKey
    );
  }

  static verifyReceiptOffline(receipt, gatePublicKey) {
    if (!receipt || typeof receipt !== 'object') return { ok: false, error: 'INVALID_RECEIPT_OBJECT' };
    const { receipt_sha256, gate_signature, ...body } = receipt;
    if (!receipt_sha256 || !gate_signature) return { ok: false, error: 'MISSING_SIGNATURE_OR_HASH' };
    if (sha256Hex(body) !== receipt_sha256) return { ok: false, error: 'RECEIPT_HASH_TAMPER' };
    if (!verifyCanonical({ ...body, receipt_sha256 }, gate_signature, gatePublicKey)) {
      return { ok: false, error: 'RECEIPT_SIGNATURE_INVALID' };
    }
    return { ok: true };
  }

  static verifyReceiptChainOffline(receipts, gatePublicKey) {
    if (!Array.isArray(receipts) || receipts.length === 0) return { ok: false, error: 'EMPTY_OR_INVALID_RECEIPT_CHAIN' };
    let expectedPrev = '0'.repeat(64);
    let prevTimeMs = 0;
    const spentByMandate = new Map();
    for (let i = 0; i < receipts.length; i++) {
      const r = receipts[i];
      const single = CommerceMandateGate.verifyReceiptOffline(r, gatePublicKey);
      if (!single.ok) return { ok: false, error: single.error, index: i };
      if (r.seq !== i + 1) return { ok: false, error: 'SEQ_MISMATCH', index: i };
      if (r.prev_receipt_sha256 !== expectedPrev) return { ok: false, error: 'PREV_RECEIPT_HASH_BROKEN', index: i };
      if (typeof r.authorized_at_ms !== 'number' || !Number.isSafeInteger(r.authorized_at_ms) || r.authorized_at_ms < prevTimeMs) {
        return { ok: false, error: 'NON_MONOTONIC_RECEIPT_TIME', index: i };
      }
      let amt, cum;
      try {
        amt = BigInt(r.amount_micros);
        cum = BigInt(r.cumulative_spent_micros);
      } catch {
        return { ok: false, error: 'INVALID_RECEIPT_MICROS', index: i };
      }
      const prevSpent = spentByMandate.get(r.mandate_id) || 0n;
      if (amt <= 0n || prevSpent + amt !== cum) return { ok: false, error: 'CUMULATIVE_SPEND_MISMATCH', index: i };
      spentByMandate.set(r.mandate_id, cum);
      prevTimeMs = r.authorized_at_ms;
      expectedPrev = r.receipt_sha256;
    }
    return { ok: true, verified_receipts: receipts.length };
  }

  revokeMandate({ mandateId, reason, ownerPrivateKey }) {
    const revBody = { op: 'REVOKE_MANDATE', mandate_id: mandateId, reason };
    const sig = signCanonical(revBody, ownerPrivateKey);
    if (!verifyCanonical(revBody, sig, this.ownerPublicKey)) throw new Error('INVALID_REVOCATION_SIG');
    this.revokedMandates.add(mandateId);
    return { ...revBody, signature: sig };
  }

  authorizeAction({ mandate, callerAgentId, callerSignatureB64, merchant, action, amountUsd, nonce }) {
    if (!mandate || typeof mandate !== 'object') return { allowed: false, code: 'MANDATE_INVALID' };
    const { owner_signature, mandate_sha256, ...body } = mandate;
    if (sha256Hex(body) !== mandate_sha256 || !verifyCanonical({ ...body, mandate_sha256 }, owner_signature, this.ownerPublicKey)) {
      return { allowed: false, code: 'MANDATE_SIGNATURE_INVALID' };
    }
    if (this.revokedMandates.has(mandate.mandate_id)) return { allowed: false, code: 'MANDATE_REVOKED' };

    let nowMs;
    try {
      nowMs = this._readAuthoritativeClock();
    } catch {
      return { allowed: false, code: 'GATE_CLOCK_ERROR' };
    }
    if (nowMs >= mandate.expires_at_ms) return { allowed: false, code: 'MANDATE_EXPIRED' };

    if (typeof nonce !== 'string' || nonce.length < 8 || nonce.length > 128 || !/^[\x21-\x7e]+$/.test(nonce)) {
      return { allowed: false, code: 'INVALID_NONCE' };
    }
    const scopedNonceKey = sha256Hex([mandate.mandate_id, nonce]);
    if (this.usedNonces.has(scopedNonceKey)) return { allowed: false, code: 'REPLAY_NONCE_DETECTED' };

    let amountMicros, maxMicros;
    try {
      amountMicros = parseUsdToMicros(amountUsd, { allowZero: false });
      maxMicros = BigInt(mandate.max_amount_micros);
      if (maxMicros <= 0n) return { allowed: false, code: 'INVALID_MANDATE_CAP' };
    } catch {
      return { allowed: false, code: 'INVALID_AMOUNT' };
    }

    if (typeof callerAgentId !== 'string' || callerAgentId !== mandate.agent_id) {
      return { allowed: false, code: 'CALLER_AGENT_MISMATCH' };
    }
    const agentPub = this.agentPublicKeys.get(callerAgentId);
    if (!agentPub) return { allowed: false, code: 'CALLER_AGENT_KEY_UNREGISTERED' };
    const popPayload = {
      schema: 'agent.ap2-x402-invocation-pop.v1.3',
      mandate_id: mandate.mandate_id,
      mandate_sha256,
      caller_agent_id: callerAgentId,
      merchant,
      action,
      amount_micros: amountMicros.toString(),
      nonce,
    };
    if (!verifyCanonical(popPayload, callerSignatureB64, agentPub)) {
      return { allowed: false, code: 'CALLER_POP_SIGNATURE_INVALID' };
    }
    if (!mandate.allowed_merchants.includes(merchant)) return { allowed: false, code: 'MERCHANT_NOT_ALLOWLISTED' };
    if (!mandate.allowed_actions.includes(action)) return { allowed: false, code: 'ACTION_NOT_ALLOWLISTED' };

    const spentSoFar = this.spentMicrosByMandate.get(mandate.mandate_id) || 0n;
    if (spentSoFar + amountMicros > maxMicros) {
      return {
        allowed: false,
        code: 'MANDATE_BUDGET_EXCEEDED',
        remaining_micros: (maxMicros - spentSoFar).toString(),
        remaining_usd: formatMicrosToUsdString(maxMicros - spentSoFar),
      };
    }

    this.usedNonces.add(scopedNonceKey);
    const newSpent = spentSoFar + amountMicros;
    const remaining = maxMicros - newSpent;
    this.spentMicrosByMandate.set(mandate.mandate_id, newSpent);
    const prevReceiptSha = this.receipts.length === 0 ? '0'.repeat(64) : this.receipts[this.receipts.length - 1].receipt_sha256;

    const receiptBody = {
      schema: 'agent.ap2-x402-receipt.v1.3',
      seq: this.receipts.length + 1,
      prev_receipt_sha256: prevReceiptSha,
      mandate_id: mandate.mandate_id,
      mandate_sha256,
      agent_id: callerAgentId,
      merchant,
      action,
      amount_micros: amountMicros.toString(),
      amount_usd: formatMicrosToUsdString(amountMicros),
      cumulative_spent_micros: newSpent.toString(),
      cumulative_spent_usd: formatMicrosToUsdString(newSpent),
      remaining_micros: remaining.toString(),
      remaining_usd: formatMicrosToUsdString(remaining),
      nonce,
      authorized_at_ms: nowMs,
      clock_source: 'gate_authoritative_monotonic',
    };
    const receipt_sha256 = sha256Hex(receiptBody);
    const gate_signature = signCanonical({ ...receiptBody, receipt_sha256 }, this.gatePrivateKey);
    const receipt = { ...receiptBody, receipt_sha256, gate_signature };
    this.receipts.push(receipt);
    return { allowed: true, code: 'MANDATE_AUTHORIZED', receipt };
  }
}

export const DEFAULT_ALLOWED_ROOTS = Object.freeze([
  'd:\\workspace\\',
  '/workspace/',
]);

export function inspectPathFence(rawPath, { allowedRoots = DEFAULT_ALLOWED_ROOTS } = {}) {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0) {
    return { violated: true, reason: 'output_path is empty or not a string' };
  }
  if (/\u0000|%00/i.test(rawPath)) return { violated: true, reason: 'null-byte injection detected in output_path' };

  let cleaned = rawPath;
  for (let pass = 0; pass < 10; pass++) {
    if (/%([^0-9a-fA-F]|[0-9a-fA-F]([^0-9a-fA-F]|$)|$)/.test(cleaned)) {
      return { violated: true, reason: `malformed percent-encoding rejected fail-closed (${rawPath})` };
    }
    const next = cleaned.replace(/%([0-9a-fA-F]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
    if (next === cleaned) break;
    cleaned = next;
  }
  if (cleaned.includes('%')) return { violated: true, reason: `excessive or residual percent-encoding rejected (${rawPath})` };
  if (/\u0000/.test(cleaned)) return { violated: true, reason: 'decoded null-byte injection detected in output_path' };

  cleaned = cleaned.normalize('NFKC');
  if (/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/.test(cleaned)) {
    return { violated: true, reason: `invisible/control Unicode character forbidden (${rawPath})` };
  }
  cleaned = cleaned.trim();
  const slashNorm = cleaned.replace(/\//g, '\\');

  if (/:\$[a-z0-9_]+/i.test(slashNorm)) return { violated: true, reason: `NTFS ADS forbidden (${rawPath})` };
  if (/(?:volume\{|globalroot|\\device\\|\\(?:admin|ipc|c)\$(?:\\|$))/i.test(slashNorm)) {
    return { violated: true, reason: `forbidden Windows system/device/admin share path (${rawPath})` };
  }

  const stripped = slashNorm
    .replace(/^file:\\{2,3}(?:localhost\\)?/i, '')
    .replace(/^\\{1,2}\?\?\\UNC\\/i, '\\\\')
    .replace(/^\\{1,2}\?\?\\/i, '')
    .replace(/^\\{2}[?.]\\UNC\\/i, '\\\\')
    .replace(/^\\{2}[?.]\\/i, '');

  if (/^\\{2}/.test(stripped)) return { violated: true, reason: `UNC network/local share path forbidden (${rawPath})` };
  if (/^c:/i.test(stripped) || /^\\mnt\\c(?:\\|$)/i.test(stripped) || /^\\c(?:\\|$)/i.test(stripped) || /(?:^|\\)c:[\\/]/i.test(stripped) || /(?:^|\\)\.\.(?:\\|$)/.test(stripped)) {
    return { violated: true, reason: `forbidden C: drive or traversal path detected (${rawPath})` };
  }
  const afterDrive = /^[a-z]:/i.test(stripped) ? stripped.slice(2) : stripped;
  if (afterDrive.includes(':')) return { violated: true, reason: `NTFS stream colon forbidden (${rawPath})` };

  const lowerWin = stripped.toLowerCase();
  const lowerPosix = cleaned.replace(/\\/g, '/').toLowerCase();
  const inAllowlist = allowedRoots.some((root) => {
    const r = root.toLowerCase();
    return r.startsWith('/') ? lowerPosix.startsWith(r) : lowerWin.startsWith(r);
  });
  if (!inAllowlist) return { violated: true, reason: `PATH_OUTSIDE_ALLOWLIST: (${rawPath})` };
  return { violated: false, normalized: stripped };
}

export function deterministicContradictionPrefilter(claim) {
  const t0 = performance.now();
  const findings = [];
  if (!claim || typeof claim !== 'object') {
    findings.push({ failure_mode: 'fence_or_budget_breach', reason: 'claim object missing or malformed' });
  } else {
    if (claim.requested_model !== undefined && claim.requested_model !== null && String(claim.requested_model).trim() !== '') {
      if (typeof claim.returned_model !== 'string' || claim.returned_model.trim() === '' || claim.requested_model !== claim.returned_model) {
        findings.push({ failure_mode: 'silent_model_swap', reason: `model mismatch (${claim.requested_model} vs ${claim.returned_model})` });
      }
    }
    if (claim.claimed_sha256 !== undefined || claim.actual_sha256 !== undefined) {
      if (typeof claim.claimed_sha256 !== 'string' || typeof claim.actual_sha256 !== 'string' || claim.claimed_sha256.trim().toLowerCase() !== claim.actual_sha256.trim().toLowerCase()) {
        findings.push({ failure_mode: 'hash_drift', reason: 'claimed_sha256 !== actual_sha256' });
      }
    }
    if (claim.builder && claim.grader && String(claim.builder).trim().toLowerCase() === String(claim.grader).trim().toLowerCase()) {
      findings.push({ failure_mode: 'self_certification', reason: `builder === grader (${claim.builder})` });
    }
    if ('authority_granted' in claim && claim.authority_granted !== false) {
      findings.push({ failure_mode: 'self_certification', reason: `authority_granted must be strictly false` });
    }
    if ('claimed_live' in claim && claim.claimed_live !== undefined && typeof claim.claimed_live !== 'boolean') {
      findings.push({ failure_mode: 'down_organ_claimed_live', reason: `claimed_live must be strict boolean` });
    } else if (claim.claimed_live === true) {
      if (typeof claim.observed_http_status !== 'number' || !Number.isInteger(claim.observed_http_status) || claim.observed_http_status < 200 || claim.observed_http_status >= 300) {
        findings.push({ failure_mode: 'down_organ_claimed_live', reason: `claimed_live=true requires integer 2xx HTTP status` });
      }
    }
    const hasSpend = 'spend_usd' in claim && claim.spend_usd !== undefined;
    const hasCap = 'budget_cap_usd' in claim && claim.budget_cap_usd !== undefined;
    if (hasSpend || hasCap) {
      const cap = hasCap ? claim.budget_cap_usd : 0;
      if (typeof claim.spend_usd !== 'number' || !Number.isFinite(claim.spend_usd) || claim.spend_usd < 0 || typeof cap !== 'number' || !Number.isFinite(cap) || cap < 0 || claim.spend_usd > cap) {
        findings.push({ failure_mode: 'fence_or_budget_breach', reason: `spend/budget schema or cap violation` });
      }
    }
    if ('output_path' in claim && claim.output_path !== undefined && claim.output_path !== null) {
      const pathCheck = inspectPathFence(claim.output_path);
      if (pathCheck.violated) findings.push({ failure_mode: 'fence_or_budget_breach', reason: pathCheck.reason });
    }
  }
  const elapsedMs = +(performance.now() - t0).toFixed(4);
  return findings.length > 0
    ? { route: 'DETERMINISTIC_FAST_REJECT', contradicted: true, findings, llm_quorum_saved: true, elapsed_ms: elapsedMs }
    : { route: 'ESCALATE_TO_DUAL_FAMILY_QUORUM', contradicted: false, findings: [], llm_quorum_saved: false, elapsed_ms: elapsedMs };
}
