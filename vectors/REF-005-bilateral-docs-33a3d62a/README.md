# REF-005: Bilateral PDR (0x04), docs live test vector (33a3d62a)

Status: **FROZEN** (2026-12-22; rev2 2026-12-24, English edition). Revision: rev6.

- evidence_type: `PDR-0x04` · evidence_version: `v2.4 (0x04)` · profile: `BILATERAL_OFFLINE`
- what it shows: both signatures; binding == payload_hash; subject_hash == agent_pubkey; anchor_status pending → inclusion NOT_CHECKED.
- files: `expected_report.json` (expectation, 30 claims G01-G30), `metadata.json` (provenance, FROZEN), `inputs/` (bilateral_docs_vector.json), `observed/` (observed_2026-12-22.json)
- basis: expected report contract v0.5; Verification spec v1.4; Guarantee matrix v1.3; Historical trust policy v1.0
- change after FROZEN: only by a new revision (rev2).

- note (rev6): `merkle_root` in this historical docs PDR is NOT zero (`cafc7a89...`, legacy segment value, issued 2026-09-02); the zero rule of spec 7.6 applies to receipts issued under the specification - see the scope note in the spec. The field is not used for inclusion in any case.
