# AOTrust evidence package: example REF-001 (PUBLIC_EXAMPLE)

A self-contained evidence package for a single receipt: plain PDR `2ac35c78`
(seq 251, 2026-11-12, UNPAID). Built from the frozen reference REF-001 (2026-12-22).
Profiles: RECEIPT, OFFLINE_SIGNATURE, OFFLINE_INCLUSION, HISTORICAL_TRUST_MATERIALS.

## What is inside
- `receipt/pdr.bin`: the 239 raw bytes of the receipt.
- `proofs/inclusion.json`: the Merkle leaf (145 B), the path, index/size and the anchor root (snapshot 2026-12-22, anchor 126 / size 301).
- `proofs/anchor.json`: anchor context (seq, root, timestamp, transactions).
- `trust/issuer-key.json`: the notary public key (from keys.json v1.0, published 2026-12-22).
- `trust/key-history.json`: key history facts and applicability (valid_from UNKNOWN).
- `observations/api-verify-2026-12-22.json`: the API verification snapshot from 2026-12-22.
- `manifest.json`: inventory (roles, sizes, SHA-256 of every file).

## What this package can and cannot show
- Can: the receipt format, the notary signature, the leaf binding, and inclusion into the anchor root recorded on 2026-12-22.
- Cannot: that the root was published on-chain (check `get_root` via a public NEAR RPC), that the original content matches (original content is not included), or that the signing key was valid at issue time (historical applicability NOT_ESTABLISHED, valid_from UNKNOWN).

Verify it with `verify_package.py` (tools/verify_package.py in this repository):
`python3 verify_package.py examples/evidence-package-REF-001`
