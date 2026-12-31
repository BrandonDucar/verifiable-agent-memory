# verifiable-agent-memory

**Why AI agents that write their own tests still fail 13/13 attacks — and the zero-dependency adversarial verifier that fixes it.**

Part of the DreamNet verifiable-agent toolkit — see the live verifier at [dreamnet.ink/verify](https://dreamnet.ink/verify).

When our build agent shipped `v1.0.0` of this bi-temporal memory ledger and agentic spend-cap gate, it passed **16/16 of its own unit tests**. An independent challenger agent then broke `v1.0.0` in **13/13 ways in 10 minutes** — including an infinite wallet drain where `.toFixed(4)` rounded `$0.00004` back to `$0.0000` so 500 calls drained `$0.02` out of a `$0.01` cap while spent balance stayed `$0.00`. Round 2 closed all 13 and exposed **8 more** Unicode/UNC/NBSP edge cases. Round 3 (`v1.3.0`) **held all 21/21 adversarial vectors** with `0` external dependencies.

## Quickstart (`< 1 second`, `0` dependencies)

```bash
git clone https://github.com/BrandonDucar/verifiable-agent-memory.git
cd verifiable-agent-memory
npm test
```

Runs the full test suite: the **21-vector adversarial benchmark** (`test/adversarial-bench.test.mjs`) proving `v1.0.0` breaks on the live exploit suite while `v1.3.0` fails closed on every single vector, a **unit suite** (`test/unit.test.mjs`) pinning the public API's everyday behavior, and an **MCP smoke test** (`test/mcp-smoke.test.mjs`) that spawns the MCP server below and drives it over stdio.

## Tests

| File | What it pins |
|---|---|
| `test/adversarial-bench.test.mjs` | Before/after attack proof: `v1.0.0` (kept in `test/v1-baseline-vulnerable.mjs`) breaks, `v1.3.0` holds — spend-cap drain, RBAC, tombstones, path fence, type coercion |
| `test/unit.test.mjs` | Public API behavior: canonical JSON + SHA-256 vectors, sign/verify round-trips, exact BigInt money parsing, fact append/retrieval, duplicate and malformed-record rejection, hash-chain tamper detection (`ENTRY_HASH_TAMPER`, `SIGNATURE_INVALID`), bitemporal `queryAsOf` (world-time vs knowledge-time), revocation/supersede semantics, mandate-gate allow/deny codes, receipt + receipt-chain verification, pre-filter and path-fence outcomes |
| `test/mcp-smoke.test.mjs` | The MCP server as a real client sees it: `initialize`, `tools/list`, and `tools/call` round-trips against the live ledger |

## MCP server

`bin/verifiable-memory-mcp.mjs` is a zero-dependency [Model Context Protocol](https://modelcontextprotocol.io) server (JSON-RPC 2.0 over stdio) that exposes the library itself — every tool calls the real API in `src/index.mjs`, nothing is stubbed.

```bash
node bin/verifiable-memory-mcp.mjs            # in-memory ledger (default)
node bin/verifiable-memory-mcp.mjs --store ./ledger-store.json
```

Also registered as the package's `verifiable-memory-mcp` bin and as `npm run mcp`. By default the ledger lives in memory and resets on exit. With `--store <path>` (or `VAM_STORE_PATH`), ledger entries and the server signer's keypair persist to that JSON file (mode `0600` — it contains a private key; a restarted server re-verifies the stored chain before serving). The server asserts facts as signer `mcp-server` (role `auditor`; override with `VAM_SIGNER_ID` / `VAM_SIGNER_ROLE`). The mandate gate's owner/gate keys are per-session and are not persisted.

Tools:

| Tool | Calls |
|---|---|
| `assert_fact` | `BiTemporalVerifiableLedger.assertFact` |
| `supersede_fact` | `BiTemporalVerifiableLedger.supersedeFact` |
| `revoke_fact` | `BiTemporalVerifiableLedger.revokeFact` |
| `query_facts` | `BiTemporalVerifiableLedger.queryAsOf` (bitemporal) |
| `check_revocation` | `computeClaimKey` + `checkRevocationTombstone` |
| `verify_chain` | `BiTemporalVerifiableLedger.verifyChainOffline` |
| `get_server_info` | Session signer/owner/gate public keys (PEM) + counts |
| `issue_mandate` | `CommerceMandateGate.issueMandate` (server signs as owner) |
| `authorize_action` | `CommerceMandateGate.authorizeAction` |
| `verify_receipt` | `CommerceMandateGate.verifyReceiptOffline` |
| `verify_receipt_chain` | `CommerceMandateGate.verifyReceiptChainOffline` |

Example — append a fact (one JSON-RPC message per line on stdin):

```json
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"example","version":"0"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"assert_fact","arguments":{"factId":"f1","subject":"org","predicate":"status","object":"Active","validAtMs":1766000000000}}}
```

The `tools/call` response wraps the signed ledger record (`seq`, `prev_hash`, `entry_hash`, `signature`, …) as JSON text in `result.content[0].text`. Library errors (duplicate fact id, tombstoned claim, bad timestamp) come back as tool results with `isError: true`; unknown tools and methods are JSON-RPC errors (`-32602` / `-32601`).

## Adversarial Scorecard (`v1.0.0` vs `v1.3.0`)

| Attack Class | `v1.0.0` (Passed 16/16 Self-Tests) | `v1.3.0` (Hardened) |
|---|---|---|
| Micro-salami `.toFixed(4)` infinite spend-cap drain (`$0.00004 x 500` on `$0.01` cap) | **BROKEN** (`$0.02` drained, spent=`$0`) | **HOLDS** (`BigInt` micro-dollars; 251st call rejected) |
| Unauthorized cross-signer revocation of auditor facts | **BROKEN** (low-trust agent erases auditor truth) | **HOLDS** (strict RBAC rank hierarchy at write + verify) |
| Revoked claim resurrection via new ID / NBSP ` ` / ZWSP | **BROKEN** (revoked claim returns authoritative) | **HOLDS** (NFKC + whitespace-immune claim-key tombstones) |
| Leaked mandate caller impersonation (`agentId` spoof) | **BROKEN** (rogue drains victim mandate) | **HOLDS** (mandatory `callerAgentId` + Ed25519 PoP) |
| Caller-supplied `nowMs: 0` resurrecting expired mandate | **BROKEN** (expired mandate executes forever) | **HOLDS** (constructor-injected monotonic gate clock only) |
| Unsigned / partial-hash receipts & dropped receipt #1 | **BROKEN** (amounts & agent tamperable) | **HOLDS** (Ed25519 gate-signed + `verifyReceiptChainOffline`) |
| Path fence bypass (`%ZZ`, NFKC `Ｃ：`, `ADMIN$`, `Volume{`, UNC, `:$DATA`) | **BROKEN** (`10/10` bypasses passed) | **HOLDS** (fail-closed `%` + strict workspace allowlist) |
| Key rotation bricking historical verification | **BROKEN** (`SIGNATURE_INVALID` on history) | **HOLDS** (immutable `signerKeyHistory` + `rotateSignerKey`) |
| Type coercion (`spend_usd: "5.00"`, `claimed_live: "true"`, `authority_granted: true`) | **BROKEN** (all passed pre-filter) | **HOLDS** (strict fail-closed schema validation) |

## License

MIT
