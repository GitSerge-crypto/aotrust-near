# REF-004: CR1 full audit view, NEAR Intents swap (bc863884)

Status: **FROZEN** (2026-12-22; rev2 2026-12-24, English edition). Revision: rev8.

- evidence_type: `CR1-full` · evidence_version: `AOT-CR1` · profile: `CR1_FULL_OFFLINE`
- what it shows: 17 slots → merkle_root == work_hash; 1Click signature VALID (trust in the provider key is NOT_ASSESSED → G21 CONDITIONAL).
- files: `expected_report.json` (expectation, 30 claims G01-G30), `metadata.json` (provenance, FROZEN), `inputs/` (full.json, view.json), `observed/` (pdr_verify_bc863884.json)
- basis: expected report contract v0.5; Verification spec v1.4; Guarantee matrix v1.3; Historical trust policy v1.0
- change after FROZEN: only by a new revision (rev2).
