# Governance — verifiable-agent-memory

## Maintainer

This project is maintained by **Brandon Ducar** (GitHub: [@BrandonDucar](https://github.com/BrandonDucar)), who is the sole maintainer and final decision-maker for the project.

## How decisions are made

- The maintainer makes all final decisions on scope, releases, and security response.
- Significant changes (public API changes, changes to the receipt/signing format, changes to the mandate-gate's authorization semantics) are proposed in a GitHub issue first, with the rationale and the adversarial-test impact stated, before code lands.
- Because this library's purpose is fail-closed verification, any change that weakens a check must ship with a new adversarial test vector demonstrating why the change is safe. A change that makes a previously-held attack vector pass is reverted, not debated.
- Releases are versioned from the maintainer's reviewed `main` branch. The adversarial benchmark in `test/` must pass in full before a release is tagged.

## Contributions

- Contributions are welcome via pull request. Every PR must keep the full test suite green, including the 21-vector adversarial benchmark and the v1.0.0 vulnerable-baseline regression proof.
- New attack vectors are contributions too: a PR that adds a reproducible adversarial case (even — especially — one the current code fails) is valued and will be reviewed on the same terms as a fix.
- By contributing, contributors agree their work is licensed under the project's MIT license.

## Security reports

- Please do **not** open a public issue for a suspected vulnerability.
- Report privately to **brandon@dreamnet.ink** with a minimal reproduction. See `SECURITY.md` for the full policy, supported versions, and response expectations.
- Confirmed vulnerabilities are fixed in a patch release with the fix, a regression test, and a note in the release history. Reporters are credited unless they ask not to be.

## Conduct

Be direct, be technical, bring evidence. Disagreements are settled by tests and reproductions, not by volume.
