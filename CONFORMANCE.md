# Conformance: reference vectors and the offline runner

This repository publishes the **frozen reference vectors** (`vectors/`) and an **offline conformance
runner** (`tools/conformance.py`) for AOTrust verification. Together they answer one question:
*recomputing the deterministic checks from the published files reproduces the published expectations?*

Normative sources stay where they are: the verification rules are in the Verification spec
(<https://docs.aotrust.link/verification-spec.html>), the boundary of every claim is in the Guarantee
matrix (<https://docs.aotrust.link/guarantee-matrix.html>), historical key interpretation is in the
Historical trust policy (<https://docs.aotrust.link/historical-trust-policy.html>). This document does
not add rules; it describes how the vectors and the runner are used.

## 1. What is in `vectors/`

Seven reference examples (frozen; changes only by a new revision):

| REF | Type | What it exercises |
|---|---|---|
| REF-001 | plain PDR 0x03 | signature, work_hash, v2 leaf binding, Merkle inclusion |
| REF-002 | plain PDR 0x03 (paid, content included) | R13 record: signature, work_hash, v2 leaf binding, inclusion, content correspondence |
| REF-003 | CR1 selective view | CR1 root binding, revealed slot proofs, hidden slot = NOT_CHECKED |
| REF-004 | CR1 full view | CR1 root binding, all 17 slot commitments, 1Click quote signature |
| REF-005 | bilateral PDR 0x04 (current docs live test vector, free-tier, 2026-12-25) | binding hash, agent signature over work_hash, pending anchor |
| REF-006 | CR1 full view (historical) | same checks on an older example |
| REF-007 | bilateral PDR 0x04 (anchored) | binding, agent signature, leaf binding, inclusion |

Each `REF-*/` folder has: `expected_report.json` (the expectation: 30 claims G01-G30 plus
`expectations.validity` checks), `metadata.json` (provenance), `inputs/`, `observed/` (dated verify
response snapshot), `README.md`. `MANIFEST.sha256` lists the sha256 of every file of the set.
Schema: `schemas/expected-report.schema.json`.

## 2. The runner

```
python3 tools/conformance.py vectors          # default: ./vectors
RESULT: PASS   (exit 0)   or   RESULT: FAIL (exit 1)
```

Requirements: Python 3.10+, `cryptography` (for the Ed25519 checks; without it signature checks are
reported SKIP). The runner is offline and reads only the files of the vector set.

What it does, in this order:

1. **Set integrity.** Recomputes sha256 of every file listed in `MANIFEST.sha256` and reports files
   that are not listed.
2. **Deterministic expectations (class II).** For every `REF-*`, recomputes the checks of
   `expected_report.json -> expectations.validity[*]` from the files of that reference and compares
   the result with `expected_status`:
   - `format_parse` (239 bytes; version in {0x03, 0x04});
   - `issuer_signature` (Ed25519 over the AOTrust frame `u32le(2147484061) | u32le(175) | payload`);
   - `work_hash_mapping` (0x03: observed work_hash == payload_hash; CR1: Merkle root = payload_hash);
   - `content_correspondence` (SHA-256 of `inputs/content.md` == payload_hash; REF-002);
   - `cr1_root_binding`, `cr1_revealed_slot_proofs`, `cr1_full_slot_commitments`
     (AOT-CR1 leaf / node / Merkle rules, vendored from the AOT-CR1 library);
   - `provider_signature` (1Click quote signature; the signing message is vendored from the
     AOT-CR1 library; slot 15 of the full view);
   - `bilateral_binding` (sha256(work_hash | agent_sig | agent_pubkey) == payload_hash) and
     `agent_signature` (Ed25519 over the frame of work_hash);
   - `leaf_binding` (leaf_data 145 B, kind 0x10, pdr_digest == sha256(PDR), work_hash bytes == observed work_hash);
   - `merkle_inclusion` (RFC 9162 inclusion proof against anchor_root; bounds 0<=index<size, size 1 = empty path, (fn,sn) must end at (0,0)).
3. **Offline class rule.** Expectations that cannot be computed offline (`external_root`,
   `payment_settlement`) must be stated as NOT_CHECKED or NOT_APPLICABLE; the runner reports them
   as SKIP and flags a rule mismatch if the expectation claims anything else.
4. Prints a per-reference table and `RESULT: PASS` / `RESULT: FAIL`.

Negative test: change one byte of a PDR inside a copy of the set and rebuild its MANIFEST: the
runner reports INVALID for the affected checks and `RESULT: FAIL` (exit 1).

## 3. What conformance covers, and what it does not

Covered: the deterministic expectations of the seven references (class II of the vector invariants),
the integrity of the set, and the offline-class rule for non-computable expectations.

Not covered: live observations (class IV: anchor state, settlement), policy-dependent expectations
(class III), environment-specific values (class V), free-text claim wording beyond the enumerated
statuses, and anything that needs the AOTrust API or a network.

`observed` is never normative: `observed/*.json` are dated snapshots of an API response, included
so that leaf_data, inclusion paths and the anchor root of a reference are available offline.
`expected_report.json` is the expectation; the two are kept as separate classes by design.

## 4. Using your own implementation

1. Recompute the class-II checks with your own verifier.
2. Compare the statuses with `expectations.validity[*].expected_status` (the same comparison the
   runner performs).
3. Treat `conditional_expectations` and `dynamic_fields` as out of scope of the offline run:
   they describe other modes (EXTERNAL_NETWORK, RPC) and values that change over time.

If your verifier disagrees with a frozen vector on a deterministic check, the vector (or the
specification) is right until a new revision says otherwise; a disagreement is a conformance
finding and should be reported (see `SECURITY.md` for the contact).

## 5. Versions

- `vectors/` — reference set **rev7** (2026-12-25; commit `f192c03` of this repository, `vectors/MANIFEST.sha256` sha256 fbe9ec70d333f23e21287bfb15a9a9c3a33005acb19aeca46498de84bbf248ae — recompute it yourself): rev2 was the English edition (2026-12-22 rev1
  frozen); rev3 added `inputs/agent_sig_b64.txt` to REF-007; rev4 added REF-002 (Public Content PDR
  from the R13 paid-agent scenario, content included); rev5 adds the `content_correspondence`
  expectation to REF-002; rev6 adds the REF-005 legacy merkle_root note and runner v1.2; rev7 replaces REF-005 with the current docs live test vector (free-tier bilateral, seq 300, shield 0536ea88; merkle_root = 32 zero bytes) and withdraws the 2026-09-02 legacy docs example from the set. rev8 aligns the REF-005 expected_report header (verification_spec_version 1.4). Values and expected statuses of the other references are unchanged since rev1.
- `tools/conformance.py` — v1.2 (2026-12-25): leaf work_hash check, NOT_CHECKED fallback; v1.1 (2026-12-25): observed work_hash check, Merkle bounds and
  completeness, content check; v1.0 (2026-12-24).
- `schemas/expected-report.schema.json` — 1.0 (2026-12-24), English edition of draft v0.5.

The runner implements no normative rules of its own: the CR1 and 1Click message rules are taken
from the AOT-CR1 library (aotrust-confidential-receipts, MIT, (c) 2026 AOTrust).
