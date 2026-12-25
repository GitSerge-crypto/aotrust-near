# vectors/: frozen reference examples (reference set rev8, 2026-12-25)

Status: **FROZEN** (rev1 2026-12-22; rev2 2026-12-24: English edition, values unchanged; rev3 2026-12-24: REF-007 adds the missing agent_sig material; rev4 2026-12-25: REF-002 added — Public Content PDR from the R13 paid-agent scenario; rev5 2026-12-25: REF-002 gains the content_correspondence expectation; rev6 2026-12-25: REF-005 legacy merkle_root note; rev7 2026-12-25: REF-005 replaced by the current docs example (0536ea88); legacy 33a3d62a withdrawn; rev8 2026-12-25: REF-005 expected_report header aligned to spec 1.4). Any change only by a new revision.

| REF | Folder | Type | Profile |
|---|---|---|---|
| REF-001 | `REF-001-plain-pdr-2ac35c78/` | PDR-0x03 | OFFLINE_INCLUSION |
| REF-002 | `REF-002-public-content-0ab2ebe7/` | PDR-0x03 | OFFLINE_INCLUSION |
| REF-003 | `REF-003-cr1-selective-bc863884/` | CR1-selective | CR1_SELECTIVE_OFFLINE |
| REF-004 | `REF-004-cr1-full-bc863884/` | CR1-full | CR1_FULL_OFFLINE |
| REF-005 | `REF-005-bilateral-docs-0536ea88/` | PDR-0x04 | BILATERAL_OFFLINE |
| REF-006 | `REF-006-cr1-full-88f40035/` | CR1-full | CR1_FULL_OFFLINE |
| REF-007 | `REF-007-bilateral-275ab5cc/` | PDR-0x04 | BILATERAL_INCLUSION_OFFLINE |

Structure: `expected_report.json` (expectation), `metadata.json` (provenance, FROZEN), `inputs/`, `observed/`, `README.md`.
Checksums: `MANIFEST.sha256`.

Revision notes: rev2 (2026-12-24) is an English edition of the rev1 set (2026-12-22); values, hashes, statuses and claim identifiers are unchanged. rev3 (2026-12-24) adds `inputs/agent_sig_b64.txt` to REF-007 (the bytes whose sha256 was already declared in its input_set), so every deterministic expectation of the set is recomputable from the published files. rev4 (2026-12-25) adds REF-002 (Public Content PDR from the R13 paid-agent scenario, content included); the six rev3 references are unchanged. rev5 (2026-12-25) adds the content_correspondence expectation to REF-002 and hardens tools/conformance.py (observed work_hash check, Merkle bounds and completeness, content check).
