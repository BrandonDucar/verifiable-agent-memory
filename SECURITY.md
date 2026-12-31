# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 1.3.x | ✅ |
| < 1.3 (including the v1.0.0 baseline kept in `test/` for regression proof) | ❌ — the v1.0.0 baseline is intentionally vulnerable and exists only as a test fixture; never deploy it |

## Reporting a vulnerability

Please do not open a public issue for a suspected vulnerability.

Report privately to **brandon@dreamnet.ink** with:

- a minimal reproduction (the smallest ledger/mandate input sequence that triggers it),
- the version and commit you tested,
- what the fail-closed behavior should have been.

You should receive an acknowledgement within a few days. Confirmed issues are fixed in a patch release, with a regression test added to the adversarial benchmark and a note in the release history. Reporters are credited unless they ask not to be.

## Security model

verifiable-agent-memory is a zero-dependency, in-process library plus a stdio MCP server. It makes no network calls. Its security surface is the integrity of the ledger and the mandate gate:

- **Tamper evidence** — every entry is hash-chained and Ed25519-signed; `verifyChainOffline` detects entry-hash and signature tampering.
- **Fail-closed validation** — strict schema checks reject type coercion (e.g. string amounts, string booleans) rather than coercing.
- **Exact money math** — mandate amounts are parsed and compared as BigInt micro-dollars; floating-point rounding must never move a balance.
- **Revocation that sticks** — claim keys are NFKC-normalized and whitespace-immune, so a revoked claim cannot be resurrected under a look-alike ID.
- **Monotonic gate clock** — mandate expiry is evaluated only against the constructor-injected clock, never a caller-supplied timestamp.
- **Key rotation without history loss** — signer key history is immutable and retained, so entries signed before a rotation still verify.

When run as an MCP server with `--store`, the store file contains a private key and is written with mode `0600`; protect it like any other key file.
