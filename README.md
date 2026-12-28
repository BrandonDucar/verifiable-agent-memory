# verifiable-agent-memory

**Why AI agents that write their own tests still fail 13/13 attacks — and the zero-dependency adversarial verifier that fixes it.**

When our build agent shipped `v1.0.0` of this bi-temporal memory ledger and agentic spend-cap gate, it passed **16/16 of its own unit tests**. An independent challenger agent then broke `v1.0.0` in **13/13 ways in 10 minutes** — including an infinite wallet drain where `.toFixed(4)` rounded `$0.00004` back to `$0.0000` so 500 calls drained `$0.02` out of a `$0.01` cap while spent balance stayed `$0.00`. Round 2 closed all 13 and exposed **8 more** Unicode/UNC/NBSP edge cases. Round 3 (`v1.3.0`) **held all 21/21 adversarial vectors** with `0` external dependencies.

## Quickstart (`< 1 second`, `0` dependencies)

```bash
git clone https://github.com/BrandonDucar/verifiable-agent-memory.git
cd verifiable-agent-memory
npm test
```

Runs the full **21-vector adversarial benchmark** (`test/adversarial-bench.test.mjs`) proving `v1.0.0` breaks on the live exploit suite while `v1.3.0` fails closed on every single vector.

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
