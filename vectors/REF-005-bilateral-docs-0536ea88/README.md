# REF-005: Bilateral PDR (0x04), docs live test vector (0536ea88)

Status: **FROZEN** (2026-12-25). Revision: rev8 (replaces the 2026-09-02 docs example of 33a3d62a).

- evidence_type: `PDR-0x04` · evidence_version: `v2.4 (0x04)` · profile: `BILATERAL_OFFLINE`
- what it shows: both signatures (notary + agent); binding == payload_hash; subject_hash == agent_pubkey; `merkle_root` and `payment_hash` are 32 zero bytes; anchor_status pending → inclusion NOT_CHECKED.
- origin: docs page `bilateral.html` section 6 (live test vector) - a free-tier (UNPAID) bilateral PDR, issued 2026-12-25 (2026-12-25T12:55:36Z), seq 300, shield id `0536ea88`; the API lookup returns the same PDR.
- files: `expected_report.json` (expectation, 30 claims G01-G30), `metadata.json` (provenance, FROZEN), `inputs/` (bilateral_docs_vector.json), `observed/` (observed_2026-12-25.json)
- basis: expected report contract v0.5; Verification spec v1.4; Guarantee matrix v1.3; Historical trust policy v1.0
- change after FROZEN: only by a new revision.
- note: the previous REF-005 (docs example of 2026-09-02, shield 33a3d62a, legacy non-zero `merkle_root`) is withdrawn from the set; the zero rule and its scope note are in the spec 7.6.
