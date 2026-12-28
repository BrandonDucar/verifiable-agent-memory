#!/usr/bin/env node
/**
 * verifiable-agent-memory — MCP server (zero-dependency, stdio transport).
 *
 * Exposes the real library in src/index.mjs as Model Context Protocol tools
 * over newline-delimited JSON-RPC 2.0 on stdin/stdout:
 * the bi-temporal Ed25519 fact ledger (assert / supersede / revoke / query /
 * verify) and the commerce mandate gate (issue / authorize / verify receipts).
 *
 * Usage:
 *   node bin/verifiable-memory-mcp.mjs [--store <path>]
 *
 * Environment:
 *   VAM_STORE_PATH  Same as --store. Off by default: the ledger is in-memory
 *                   and resets when the server exits. When a store path is
 *                   given, ledger entries AND the server signer's keypair are
 *                   persisted to that JSON file (written with mode 0600) so a
 *                   restarted server can keep verifying its own chain. The
 *                   file contains a private key — treat it like one.
 *   VAM_SIGNER_ID   Signer id the server asserts facts as (default "mcp-server").
 *   VAM_SIGNER_ROLE Ledger role for that signer (default "auditor").
 *
 * The mandate gate's owner/gate keys are generated fresh per server session
 * and are NOT persisted; mandates and receipts live for the session. Use the
 * get_server_info tool to fetch the session public keys for offline checks.
 */

import fs from 'node:fs';
import crypto from 'node:crypto';
import {
  BiTemporalVerifiableLedger,
  CommerceMandateGate,
  computeClaimKey,
  generateEd25519Keypair,
} from '../src/index.mjs';

const PROTOCOL_VERSION = '2024-11-05';
let serverVersion = '1.4.0';
try {
  const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
  if (typeof pkg.version === 'string') serverVersion = pkg.version;
} catch { /* keep fallback version */ }

// ---------------------------------------------------------------------------
// Server state: ledger signer, ledger, mandate gate
// ---------------------------------------------------------------------------

function parseStorePath() {
  const idx = process.argv.indexOf('--store');
  if (idx >= 0 && process.argv[idx + 1]) return process.argv[idx + 1];
  return process.env.VAM_STORE_PATH || null;
}

const storePath = parseStorePath();
const signerId = process.env.VAM_SIGNER_ID || 'mcp-server';
const signerRole = process.env.VAM_SIGNER_ROLE || 'auditor';

let signerKeys;
let savedEntries = null;
if (storePath && fs.existsSync(storePath)) {
  const saved = JSON.parse(fs.readFileSync(storePath, 'utf8'));
  signerKeys = {
    publicKey: crypto.createPublicKey(saved.signerPublicKeyPem),
    privateKey: crypto.createPrivateKey(saved.signerPrivateKeyPem),
  };
  savedEntries = saved.entries || [];
} else {
  signerKeys = generateEd25519Keypair();
}

const ledger = new BiTemporalVerifiableLedger();
ledger.registerSigner(signerId, signerKeys.publicKey, signerRole);
if (savedEntries) {
  ledger.entries = savedEntries;
  const check = ledger.verifyChainOffline();
  if (!check.ok) {
    process.stderr.write(`verifiable-memory-mcp: stored ledger failed verification (${check.error} at index ${check.index}); refusing to start\n`);
    process.exit(1);
  }
}

function saveStore() {
  if (!storePath) return;
  const state = {
    version: 1,
    signerId,
    signerRole,
    signerPublicKeyPem: signerKeys.publicKey.export({ format: 'pem', type: 'spki' }),
    signerPrivateKeyPem: signerKeys.privateKey.export({ format: 'pem', type: 'pkcs8' }),
    entries: ledger.entries,
  };
  const tmp = `${storePath}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
  fs.renameSync(tmp, storePath);
}

const ownerKeys = generateEd25519Keypair();
const gateKeys = generateEd25519Keypair();
const gate = new CommerceMandateGate({
  ownerPublicKey: ownerKeys.publicKey,
  gatePrivateKey: gateKeys.privateKey,
  gatePublicKey: gateKeys.publicKey,
  clockFn: () => Date.now(),
});

function lastRecordedAtMs() {
  return ledger.entries.length === 0 ? 0 : ledger.entries[ledger.entries.length - 1].recorded_at_ms;
}

function nextRecordedAt(requested) {
  if (requested !== undefined && requested !== null) return requested;
  return Math.max(Date.now(), lastRecordedAtMs() + 1);
}

// ---------------------------------------------------------------------------
// Tools — every handler calls the real library API
// ---------------------------------------------------------------------------

const TOOLS = [
  {
    name: 'assert_fact',
    description: 'Append a signed fact to the bi-temporal ledger as the server signer. Returns the full signed ledger record (seq, prev_hash, entry_hash, signature).',
    inputSchema: {
      type: 'object',
      properties: {
        factId: { type: 'string' },
        subject: { type: 'string' },
        predicate: { type: 'string' },
        object: { description: 'Claim object value (usually a string).' },
        evidenceLevel: { type: 'string', description: 'Defaults to DECLARED.' },
        validAtMs: { type: 'number', description: 'World-time the fact becomes valid (epoch ms).' },
        validUntilMs: { type: 'number', description: 'Optional exclusive world-time end of validity (epoch ms).' },
        recordedAtMs: { type: 'number', description: 'Optional transaction-time (epoch ms); defaults to a server monotonic clock.' },
      },
      required: ['factId', 'subject', 'predicate', 'object', 'validAtMs'],
    },
    handler(args) {
      const rec = ledger.assertFact({
        factId: args.factId,
        subject: args.subject,
        predicate: args.predicate,
        object: args.object,
        evidenceLevel: args.evidenceLevel,
        validAtMs: args.validAtMs,
        validUntilMs: args.validUntilMs ?? null,
        recordedAtMs: nextRecordedAt(args.recordedAtMs),
        signerId,
        privateKey: signerKeys.privateKey,
      });
      saveStore();
      return rec;
    },
  },
  {
    name: 'supersede_fact',
    description: 'Supersede an existing fact with a newer one: the old fact stops being valid at the new fact\'s validAtMs. Returns { newRecord, tombstone }.',
    inputSchema: {
      type: 'object',
      properties: {
        oldFactId: { type: 'string' },
        newFact: {
          type: 'object',
          properties: {
            factId: { type: 'string' },
            subject: { type: 'string' },
            predicate: { type: 'string' },
            object: {},
            evidenceLevel: { type: 'string' },
            validAtMs: { type: 'number' },
            validUntilMs: { type: 'number' },
          },
          required: ['factId', 'subject', 'predicate', 'object', 'validAtMs'],
        },
        reason: { type: 'string' },
        recordedAtMs: { type: 'number' },
      },
      required: ['oldFactId', 'newFact'],
    },
    handler(args) {
      const out = ledger.supersedeFact({
        oldFactId: args.oldFactId,
        newFact: args.newFact,
        recordedAtMs: nextRecordedAt(args.recordedAtMs),
        reason: args.reason,
        signerId,
        privateKey: signerKeys.privateKey,
      });
      saveStore();
      return out;
    },
  },
  {
    name: 'revoke_fact',
    description: 'Revoke a fact by id, tombstoning its claim key so the same claim cannot be re-asserted. Returns the signed REVOKE record.',
    inputSchema: {
      type: 'object',
      properties: {
        targetFactId: { type: 'string' },
        reason: { type: 'string' },
        recordedAtMs: { type: 'number' },
      },
      required: ['targetFactId'],
    },
    handler(args) {
      const rec = ledger.revokeFact({
        targetFactId: args.targetFactId,
        recordedAtMs: nextRecordedAt(args.recordedAtMs),
        reason: args.reason,
        signerId,
        privateKey: signerKeys.privateKey,
      });
      saveStore();
      return rec;
    },
  },
  {
    name: 'query_facts',
    description: 'Bitemporal query: facts valid at worldTimeMs as known at knowledgeTimeMs. Optionally filter by exact subject and/or predicate.',
    inputSchema: {
      type: 'object',
      properties: {
        subject: { type: 'string' },
        predicate: { type: 'string' },
        worldTimeMs: { type: 'number', description: 'Defaults to now.' },
        knowledgeTimeMs: { type: 'number', description: 'Defaults to now.' },
      },
    },
    handler(args) {
      return ledger.queryAsOf({
        subject: args.subject ?? null,
        predicate: args.predicate ?? null,
        worldTimeMs: args.worldTimeMs ?? Date.now(),
        knowledgeTimeMs: args.knowledgeTimeMs ?? Date.now(),
      });
    },
  },
  {
    name: 'check_revocation',
    description: 'Compute the claim key for (subject, predicate, object) and report its active revocation tombstone, or null if the claim is not tombstoned.',
    inputSchema: {
      type: 'object',
      properties: {
        subject: { type: 'string' },
        predicate: { type: 'string' },
        object: {},
      },
      required: ['subject', 'predicate', 'object'],
    },
    handler(args) {
      const claimKey = computeClaimKey(args.subject, args.predicate, args.object);
      return { claim_key: claimKey, tombstone: ledger.checkRevocationTombstone(claimKey) };
    },
  },
  {
    name: 'verify_chain',
    description: 'Re-verify the whole ledger offline: sequence, prev-hash links, entry hashes, and Ed25519 signatures against signer key history.',
    inputSchema: { type: 'object', properties: {} },
    handler() {
      return ledger.verifyChainOffline();
    },
  },
  {
    name: 'get_server_info',
    description: 'Server identity for this session: signer id/role, public keys (PEM) for the ledger signer, mandate owner, and gate, plus ledger/receipt counts.',
    inputSchema: { type: 'object', properties: {} },
    handler() {
      return {
        signer_id: signerId,
        signer_role: signerRole,
        signer_public_key_pem: signerKeys.publicKey.export({ format: 'pem', type: 'spki' }),
        owner_public_key_pem: ownerKeys.publicKey.export({ format: 'pem', type: 'spki' }),
        gate_public_key_pem: gateKeys.publicKey.export({ format: 'pem', type: 'spki' }),
        ledger_entries: ledger.entries.length,
        receipts_issued: gate.receipts.length,
        store: storePath ? 'file' : 'in-memory',
      };
    },
  },
  {
    name: 'issue_mandate',
    description: 'Issue a spend-cap mandate signed by the server-as-owner and register the agent\'s public key with the gate. Returns the signed mandate object; pass it back to authorize_action.',
    inputSchema: {
      type: 'object',
      properties: {
        mandateId: { type: 'string' },
        agentId: { type: 'string' },
        agentPublicKeyPem: { type: 'string', description: 'Agent Ed25519 public key, PEM (SPKI).' },
        maxAmountUsd: { description: 'Cap in USD (number or decimal string); stored as exact BigInt micro-dollars.' },
        allowedMerchants: { type: 'array', items: { type: 'string' } },
        allowedActions: { type: 'array', items: { type: 'string' } },
        expiresAtMs: { type: 'number' },
      },
      required: ['mandateId', 'agentId', 'agentPublicKeyPem', 'maxAmountUsd', 'allowedMerchants', 'allowedActions', 'expiresAtMs'],
    },
    handler(args) {
      gate.registerAgentKey(args.agentId, crypto.createPublicKey(args.agentPublicKeyPem));
      return CommerceMandateGate.issueMandate({
        mandateId: args.mandateId,
        agentId: args.agentId,
        maxAmountUsd: args.maxAmountUsd,
        allowedMerchants: args.allowedMerchants,
        allowedActions: args.allowedActions,
        expiresAtMs: args.expiresAtMs,
        ownerPrivateKey: ownerKeys.privateKey,
      });
    },
  },
  {
    name: 'authorize_action',
    description: 'Ask the gate to authorize a spend under a mandate. The caller signature is an Ed25519 proof-of-possession over the invocation (see CommerceMandateGate.signCallerInvocation in the library). Returns { allowed, code, receipt? }.',
    inputSchema: {
      type: 'object',
      properties: {
        mandate: { type: 'object', description: 'Mandate object as returned by issue_mandate.' },
        callerAgentId: { type: 'string' },
        callerSignatureB64: { type: 'string' },
        merchant: { type: 'string' },
        action: { type: 'string' },
        amountUsd: { description: 'Amount in USD (number or decimal string).' },
        nonce: { type: 'string', description: '8-128 printable ASCII chars; single-use per mandate.' },
      },
      required: ['mandate', 'callerAgentId', 'callerSignatureB64', 'merchant', 'action', 'amountUsd', 'nonce'],
    },
    handler(args) {
      return gate.authorizeAction({
        mandate: args.mandate,
        callerAgentId: args.callerAgentId,
        callerSignatureB64: args.callerSignatureB64,
        merchant: args.merchant,
        action: args.action,
        amountUsd: args.amountUsd,
        nonce: args.nonce,
      });
    },
  },
  {
    name: 'verify_receipt',
    description: 'Verify one gate receipt offline against this session\'s gate public key (hash + Ed25519 signature).',
    inputSchema: {
      type: 'object',
      properties: { receipt: { type: 'object' } },
      required: ['receipt'],
    },
    handler(args) {
      return CommerceMandateGate.verifyReceiptOffline(args.receipt, gateKeys.publicKey);
    },
  },
  {
    name: 'verify_receipt_chain',
    description: 'Verify a full receipt chain offline: per-receipt hash/signature, sequence, prev-hash links, and cumulative spend arithmetic.',
    inputSchema: {
      type: 'object',
      properties: { receipts: { type: 'array', items: { type: 'object' } } },
      required: ['receipts'],
    },
    handler(args) {
      return CommerceMandateGate.verifyReceiptChainOffline(args.receipts, gateKeys.publicKey);
    },
  },
];

const toolByName = new Map(TOOLS.map((t) => [t.name, t]));

// ---------------------------------------------------------------------------
// JSON-RPC 2.0 over stdio (newline-delimited)
// ---------------------------------------------------------------------------

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}

function sendResult(id, result) {
  send({ jsonrpc: '2.0', id, result });
}

function sendError(id, code, message) {
  send({ jsonrpc: '2.0', id, error: { code, message } });
}

function handleRequest(msg) {
  const { id, method, params } = msg;
  switch (method) {
    case 'initialize':
      sendResult(id, {
        protocolVersion: params?.protocolVersion || PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: 'verifiable-agent-memory', version: serverVersion },
      });
      return;
    case 'ping':
      sendResult(id, {});
      return;
    case 'tools/list':
      sendResult(id, {
        tools: TOOLS.map(({ name, description, inputSchema }) => ({ name, description, inputSchema })),
      });
      return;
    case 'tools/call': {
      const tool = toolByName.get(params?.name);
      if (!tool) {
        sendError(id, -32602, `Unknown tool: ${String(params?.name)}`);
        return;
      }
      try {
        const out = tool.handler(params.arguments || {});
        sendResult(id, { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }] });
      } catch (err) {
        sendResult(id, { content: [{ type: 'text', text: `Error: ${err.message}` }], isError: true });
      }
      return;
    }
    case 'shutdown':
      sendResult(id, null);
      return;
    default:
      sendError(id, -32601, `Method not found: ${String(method)}`);
  }
}

function handleLine(line) {
  let msg;
  try {
    msg = JSON.parse(line);
  } catch {
    sendError(null, -32700, 'Parse error');
    return;
  }
  if (msg === null || typeof msg !== 'object') return;
  if (msg.id === undefined || msg.id === null) {
    // Notification: never answered. 'exit' ends the server per MCP convention.
    if (msg.method === 'exit') process.exit(0);
    return;
  }
  handleRequest(msg);
}

let buffer = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (chunk) => {
  buffer += chunk;
  let idx;
  while ((idx = buffer.indexOf('\n')) >= 0) {
    const line = buffer.slice(0, idx).trim();
    buffer = buffer.slice(idx + 1);
    if (line) handleLine(line);
  }
});
process.stdin.on('end', () => process.exit(0));
