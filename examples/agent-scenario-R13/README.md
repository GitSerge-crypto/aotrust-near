# Agent scenario R13 - a paid record of a public text, verified offline

Agent A paid AOTrust (x402, **$0.01 USDC on Base**) to record the SHA-256 of a public text.
Agent B verifies the evidence using only the files in this folder - **without calling the AOTrust API**.

## What was done
- **Content:** `content/CONFORMANCE.md` - the CONFORMANCE.md file of the public `aotrust-near`
  repository at commit `35569b3` (MIT license, 6003 bytes).
- **work_hash** = SHA-256(content) = `83780b3308ce0ddc5f1868fc77b2c050b27b99921d86ea61cc7120139279ee51` (this is the value Agent A sent to `POST /notarize`).
- **Payment:** AOTrust notarization via x402, Base mainnet (`eip155:8453`), 0.01 USDC;
  transaction `0x0ab2ebe7571f02d7495145d8b82255c2a38e3952a80915f2028b4ab2e8ea4550`, settlement reported as `verified` by the API.
- **Receipt:** 239-byte PDR `0x03`, seq 299, receipt id `0ab2ebe7`,
  timestamp 2026-12-25T08:21:27Z.
- **Anchor:** anchor **#129** (tree size 306), root
  `bdcf67489cd99ebb59f10dd77df96898625acdf302ada477f369dae1bc8dddf4`, NEAR transaction `2taqnpwoLV163snZfDRAHgQRLuvbtp7gGZLnjRLxqREp`, anchor time
  1798189421 (unix, UTC).
- **Inclusion:** `log_index` 496 (opaque append id), tree position 306 (anchor_index 305),
  proof path in `proofs/inclusion.json`.

## How Agent B verifies (offline)
```
python3 tools/agent_b_verify.py examples/agent-scenario-R13
python3 tools/agent_b_verify.py examples/agent-scenario-R13 --json
# optional on-chain anchor check (public NEAR RPC):
python3 tools/agent_b_verify.py examples/agent-scenario-R13 --rpc https://rpc.mainnet.near.org
```
What Agent B checks:
1. **package** (`tools/verify_package.py`): inventory (sha256/sizes, no unlisted files), PDR format,
   issuer Ed25519 signature, work_hash <-> PDR, leaf binding, Merkle inclusion against anchor_root;
2. **content correspondence**: SHA-256(`content/CONFORMANCE.md`) equals the PDR `payload_hash`
   (for a plain 0x03 receipt `payload_hash = work_hash`);
3. **anchor status, reported separately** (`proofs/anchor.json`): anchor number, root, transactions;
   `OFFLINE-SUPPLIED` by default, `CHAIN_MATCHED` after the optional RPC check.

## Files
- `manifest.json` - inventory of this package (sha256 and size of every file);
- `receipt/pdr.bin` - the 239-byte receipt;
- `proofs/inclusion.json`, `proofs/anchor.json` - Merkle path and anchor context;
- `trust/issuer-key.json`, `trust/key-history.json` - key material and its limits;
- `content/CONFORMANCE.md` - the recorded content;
- `observations/` - API snapshots (first snapshot while the anchor was pending, final snapshot);
- `observations/agent-b-report-2026-12-25.json` - Agent B's machine-readable report.

## What this proves - and what it does not
- **Proves (within the stated profile):** the bytes of `content/CONFORMANCE.md` hash to the
  work_hash recorded in a valid signed receipt; the leaf is included in anchor root
  `bdcf67489cd99ebb...`; the anchor record is on the NEAR contract (check with `--rpc`);
  a payment commitment is recorded in the receipt (`payment_hash`, x402 on Base), and the API reports
  the settlement as verified (transaction above; re-check that transaction on Base yourself).
- **Does not prove:** that the content is true or authored by anyone in particular; that Agent A or
  Agent B is an independent third party; any future state; or that the anchor root was published
  independently (that is the `--rpc` step).

## Honest notes
- **Both agents (A and B) are operated by AOTrust.** This is a demonstration of role separation and
  of an independent verification run on a separate machine folder, not the participation of an
  independent third party.
- The content is AOTrust's own MIT-licensed text - it is a permitted public text, not a claim
  about the outside world.
- The anchor context is taken from the API snapshot of 2026-12-25 and from the operator's anchor
  history; on-chain re-check is one command away (`--rpc`).
- Historical key applicability is NOT_ESTABLISHED (`valid_from` UNKNOWN) - see `trust/key-history.json`.

## How Agent A did it (to repeat the scenario)
```
PAYER_PRIVATE_KEY=0x... python3 tools/agent_a_record.py --content FILE --out DIR
```
See the script for the exact steps (SHA-256 -> x402 payment -> `POST /notarize` -> save receipt
and API answer). Then assemble `proofs/`, `trust/`, `observations/` and `manifest.json` as in this
folder from `GET /v1/pdr/verify/{pdr_b64}` and the published key registry.
