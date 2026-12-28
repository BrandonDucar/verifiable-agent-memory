import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Smoke test for bin/verifiable-memory-mcp.mjs: spawns the real server as a
// child process and drives it over stdio with newline-delimited JSON-RPC 2.0:
// initialize -> tools/list -> tools/call round-trips against the real ledger.

const serverPath = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'bin', 'verifiable-memory-mcp.mjs');

const EXPECTED_TOOLS = [
  'assert_fact',
  'authorize_action',
  'check_revocation',
  'get_server_info',
  'issue_mandate',
  'query_facts',
  'revoke_fact',
  'supersede_fact',
  'verify_chain',
  'verify_receipt',
  'verify_receipt_chain',
];

const VALID_AT = 1_766_000_000_000;
const RECORDED_AT = VALID_AT + 1_000;
const QUERY_AT = VALID_AT + 2_000;

function startServer() {
  const child = spawn(process.execPath, [serverPath], { stdio: ['pipe', 'pipe', 'pipe'] });
  let buf = '';
  const pending = new Map();
  child.stdout.setEncoding('utf8');
  child.stdout.on('data', (chunk) => {
    buf += chunk;
    let idx;
    while ((idx = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      if (msg.id !== undefined && pending.has(msg.id)) {
        pending.get(msg.id)(msg);
        pending.delete(msg.id);
      }
    }
  });
  const call = (id, method, params) =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(`timeout waiting for ${method}`)), 10_000);
      pending.set(id, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  const notify = (method, params) => {
    child.stdin.write(JSON.stringify({ jsonrpc: '2.0', method, params }) + '\n');
  };
  return { child, call, notify };
}

function toolResultJson(response) {
  assert.equal(response.error, undefined);
  assert.equal(response.result.isError, undefined);
  assert.equal(response.result.content[0].type, 'text');
  return JSON.parse(response.result.content[0].text);
}

test('MCP server: initialize, tools/list matches implemented tools, and a real assert/query/verify round-trip', { timeout: 20_000 }, async () => {
  const { child, call, notify } = startServer();
  try {
    const init = await call(1, 'initialize', {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'mcp-smoke-test', version: '0.0.0' },
    });
    assert.equal(init.result.serverInfo.name, 'verifiable-agent-memory');
    assert.equal(init.result.protocolVersion, '2024-11-05');
    assert.ok(init.result.capabilities.tools);

    notify('notifications/initialized', {});

    const list = await call(2, 'tools/list', {});
    const names = list.result.tools.map((t) => t.name).sort();
    assert.deepEqual(names, [...EXPECTED_TOOLS].sort());
    for (const tool of list.result.tools) {
      assert.equal(tool.inputSchema.type, 'object');
      assert.ok(tool.description.length > 0);
    }

    const asserted = toolResultJson(
      await call(3, 'tools/call', {
        name: 'assert_fact',
        arguments: {
          factId: 'smoke-1',
          subject: 'smoke',
          predicate: 'status',
          object: 'operational',
          validAtMs: VALID_AT,
          recordedAtMs: RECORDED_AT,
        },
      })
    );
    assert.equal(asserted.fact_id, 'smoke-1');
    assert.equal(asserted.seq, 1);
    assert.match(asserted.entry_hash, /^[0-9a-f]{64}$/);
    assert.equal(typeof asserted.signature, 'string');

    const queried = toolResultJson(
      await call(4, 'tools/call', {
        name: 'query_facts',
        arguments: { subject: 'smoke', worldTimeMs: QUERY_AT, knowledgeTimeMs: QUERY_AT },
      })
    );
    assert.equal(queried.length, 1);
    assert.equal(queried[0].fact_id, 'smoke-1');
    assert.equal(queried[0].object, 'operational');

    const verified = toolResultJson(await call(5, 'tools/call', { name: 'verify_chain', arguments: {} }));
    assert.deepEqual(verified, { ok: true, verified_entries: 1 });

    // Library errors surface as isError tool results, not protocol crashes.
    const dup = await call(6, 'tools/call', {
      name: 'assert_fact',
      arguments: {
        factId: 'smoke-1',
        subject: 'smoke',
        predicate: 'status',
        object: 'again',
        validAtMs: VALID_AT,
        recordedAtMs: RECORDED_AT + 1,
      },
    });
    assert.equal(dup.result.isError, true);
    assert.match(dup.result.content[0].text, /DUPLICATE_FACT_ID/);

    // Unknown tools are a protocol-level error.
    const unknown = await call(7, 'tools/call', { name: 'no_such_tool', arguments: {} });
    assert.equal(unknown.error.code, -32602);
  } finally {
    child.kill('SIGKILL');
    await new Promise((resolve) => child.once('exit', resolve));
  }
});
