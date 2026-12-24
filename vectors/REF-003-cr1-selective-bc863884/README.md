# REF-003: CR1 selective view, NEAR Intents swap (bc863884)

Status: **FROZEN** (2026-12-22; rev2 2026-12-24, English edition). Revision: rev2.

- evidence_type: `CR1-selective` · evidence_version: `AOT-CR1` · profile: `CR1_SELECTIVE_OFFLINE`
- what it shows: View: 5 disclosed slots (0,1,5,6,11) → proofs → root == work_hash; slot 15 is not disclosed (provider sig NOT_CHECKED).
- files: `expected_report.json` (expectation, 30 claims G01-G30), `metadata.json` (provenance, FROZEN), `inputs/` (view.json), `observed/` (pdr_verify_bc863884.json)
- basis: expected report contract v0.5; Verification spec v1.1; Guarantee matrix v1.1; Historical trust policy v1.0
- change after FROZEN: only by a new revision (rev2).
