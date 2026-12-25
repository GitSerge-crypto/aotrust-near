# REF-002: Public Content PDR (0x03), paid via x402, 0ab2ebe7

Status: **FROZEN** (2026-12-25; rev4). Revision: rev6.

- evidence_type: `PDR-0x03` · evidence_version: `v2.3 (0x03)` · profile: `OFFLINE_INCLUSION`
- what it shows: a 239 B PDR recorded through the live x402 rail ($0.01 USDC, Base); the signature; work_hash; the content itself (`inputs/content.md`, CONFORMANCE.md of aotrust-near at commit 35569b3, MIT — SHA-256(content) == payload_hash); the v2 leaf; inclusion (anchor 129 / size 306, snapshot); offline context.
- files: `expected_report.json` (expectation, 30 claims G01-G30), `metadata.json` (provenance, FROZEN), `inputs/` (pdr_b64.txt, content.md), `observed/` (verify.json)
- basis: expected report contract v0.5; Verification spec v1.2; Guarantee matrix v1.2; Historical trust policy v1.0
- note: from the R13 paid-agent scenario (`examples/agent-scenario-R13`); both agents of that scenario are operated by AOTrust.
- change after FROZEN: only by a new revision.
