#!/usr/bin/env python3
"""aotrust_verify.py - offline CLI verifier for AOTrust receipts and evidence packages (R09, v1.0).

Commands:
  receipt <pdr>   verify one PDR receipt offline: 239-byte format, issuer Ed25519 signature
                  over the AOTrust signing frame, fields; optional Merkle inclusion proof
  package <dir>   verify an evidence package (delegates to verify_package.py in this folder)
  proof           verify a Merkle inclusion proof only (delegates to verify_inclusion.py)

<pdr> is a base64 or hex string, or a path to a file containing one ("-" reads stdin).

Examples:
  python3 tools/aotrust_verify.py receipt "AQMB..."
  python3 tools/aotrust_verify.py receipt receipt.b64.txt --json
  python3 tools/aotrust_verify.py receipt receipt.b64.txt \
      --leaf <hex32> --proof <hex32,hex32,...> --index <int> --root <hex32> --tree-size <int>
  python3 tools/aotrust_verify.py package examples/evidence-package-REF-001
  python3 tools/aotrust_verify.py proof --leaf ... --proof ... --index ... --root ... --tree-size ...

What `receipt` checks (and what it does not):
  - format_parse     exactly 239 bytes; version 0x03 or 0x04; sig_scheme 1 (Ed25519)
  - issuer_signature Ed25519 over u32le(2147484061) | u32le(175) | payload[:175], with the
                     notary public key (--pubkey or the built-in current key)
  - inclusion        RFC 9162 audit path, only when --leaf/--proof/--index/--root/--tree-size
                     are given
  It does NOT check the anchor on-chain state, whether the anchor is settled, or any policy
  (those need a network or a policy context). The signature proves the notary signed these
  bytes; the inclusion proof proves the leaf is in the tree with the given root.

Exit codes: 0 = PASS, 1 = FAIL (a check failed), 2 = usage/technical error or INCOMPLETE
(e.g. `cryptography` is not installed, so the signature could not be checked).

Dependencies: Python 3.9+; the Ed25519 check needs `cryptography` (pip install cryptography).
No network access. Rules follow the Verification spec (docs.aotrust.link/verification-spec.html).
"""
from __future__ import annotations

import argparse
import base64
import datetime
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

PDR_LEN = 239
PDR_VERSIONS = (3, 4)
NEP413_TAG = 2147484061
# Current notary public key (same constant as conformance.py; see keys.json / the key registry).
DEFAULT_PUBKEY_HEX = "490f51f23b993eacaff54fc977d9a7689ab7d4ae91504dc6cbdeadb2dbf1f462"


def frame(payload: bytes) -> bytes:
    """AOTrust signing frame: u32le(tag) | u32le(len) | payload."""
    return struct.pack("<II", NEP413_TAG, len(payload)) + payload


def ed25519_verify(pub: bytes, sig: bytes, msg: bytes):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
    except Exception:
        return None  # cannot check
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


def parse_pdr(pdr: bytes) -> dict:
    return {
        "length": len(pdr),
        "version": pdr[0],
        "sig_scheme": pdr[1],
        "payment_anchor_type": pdr[2],
        "timestamp_unix": struct.unpack("<Q", pdr[3:11])[0],
        "issuer_id": pdr[11:47].split(b"\x00")[0].decode("utf-8", "replace"),
        "subject_hash": pdr[47:79].hex(),
        "payload_hash": pdr[79:111].hex(),
        "merkle_root": pdr[111:143].hex(),
        "payment_hash": pdr[143:175].hex(),
        "payload": pdr[:175],
        "sig": pdr[175:239].hex(),
    }


def load_pdr_bytes(text: str) -> tuple[bytes, str]:
    """Read a PDR from a base64/hex string, a file path, or '-' (stdin). Returns (bytes, source)."""
    raw = text.strip()
    source = "argument"
    if raw == "-":
        raw = sys.stdin.read().strip()
        source = "stdin"
    else:
        p = Path(raw)
        try:
            is_file = p.is_file()
        except OSError:
            is_file = False
        if is_file:
            data = p.read_bytes()
            source = p.name
            if len(data) == PDR_LEN:          # raw binary receipt (e.g. receipt/pdr.bin)
                return data, source + " (raw)"
            raw = data.decode("utf-8", errors="replace").strip()
    compact = "".join(raw.split())
    try:
        b = base64.b64decode(compact, validate=True)
        if len(b) == PDR_LEN:
            return b, source + " (base64)"
    except Exception:
        pass
    try:
        h = compact[2:] if compact.lower().startswith("0x") else compact
        b = bytes.fromhex(h)
        if len(b) == PDR_LEN:
            return b, source + " (hex)"
    except Exception:
        pass
    raise ValueError(
        f"cannot read a {PDR_LEN}-byte PDR from {source}: "
        f"decoded base64/hex does not give {PDR_LEN} bytes"
    )


def verify_merkle_rfc9162(leaf_hex: str, path: list[str], index: int, size: int,
                          root_hex: str) -> bool:
    fn, sn = index, size - 1
    r = leaf_hex.lower()
    for p in path:
        p = p.lower()
        if fn % 2 == 1 or fn == sn:
            r = hashlib.sha256(b"\x01" + bytes.fromhex(p) + bytes.fromhex(r)).hexdigest()
            while fn != 0 and fn % 2 == 0:
                fn //= 2
                sn //= 2
        else:
            r = hashlib.sha256(b"\x01" + bytes.fromhex(r) + bytes.fromhex(p)).hexdigest()
        fn //= 2
        sn //= 2
    return r == root_hex.lower()


def cmd_receipt(args) -> int:
    try:
        pdr, source = load_pdr_bytes(args.pdr)
    except ValueError as e:
        print(f"ERROR: {e}")
        return 2
    h = parse_pdr(pdr)
    pub = bytes.fromhex(args.pubkey or DEFAULT_PUBKEY_HEX)

    checks: dict[str, str] = {}
    fmt_ok = h["length"] == PDR_LEN and h["version"] in PDR_VERSIONS and h["sig_scheme"] == 1
    checks["format_parse"] = "VALID" if fmt_ok else "INVALID"

    sig = ed25519_verify(pub, bytes.fromhex(h["sig"]), frame(h["payload"]))
    checks["issuer_signature"] = {True: "VALID", False: "INVALID", None: "SKIP"}[sig]
    sig_note = "cryptography is not installed" if sig is None else ""

    inclusion_given = any(x is not None for x in
                          (args.leaf, args.proof, args.index, args.root, args.tree_size))
    if inclusion_given:
        if None in (args.leaf, args.index, args.root, args.tree_size):
            print("ERROR: inclusion needs --leaf, --index, --root and --tree-size "
                  "(--proof may be empty for a single-leaf tree)")
            return 2
        path = [x for x in (args.proof or "").replace(" ", ",").split(",") if x]
        try:
            ok = verify_merkle_rfc9162(args.leaf, path, args.index, args.tree_size, args.root)
            checks["inclusion"] = "VALID" if ok else "INVALID"
        except Exception as e:
            checks["inclusion"] = f"ERROR: {e}"

    result = "PASS"
    if "INVALID" in checks.values() or any(v.startswith("ERROR") for v in checks.values()):
        result = "FAIL"
    elif "SKIP" in checks.values():
        result = "INCOMPLETE"

    ts = datetime.datetime.fromtimestamp(h["timestamp_unix"], datetime.timezone.utc) \
        .strftime("%Y-%m-%dT%H:%M:%SZ")

    if args.json:
        report = {
            "schema": "aotrust-verify-report/1.0",
            "command": "receipt",
            "input": {"source": source, "bytes": h["length"]},
            "pdr": {
                "version": f"0x{h['version']:02x}",
                "sig_scheme": h["sig_scheme"],
                "payment_anchor_type": h["payment_anchor_type"],
                "timestamp_utc": ts,
                "issuer_id": h["issuer_id"],
                "subject_hash": h["subject_hash"],
                "payload_hash": h["payload_hash"],
                "merkle_root": h["merkle_root"],
                "payment_hash": h["payment_hash"],
            },
            "pubkey_hex": pub.hex(),
            "checks": checks,
            "result": result,
        }
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"receipt: {h['length']} bytes, version 0x{h['version']:02x}, sig_scheme {h['sig_scheme']}")
        print(f"issuer_id: {h['issuer_id']}")
        print(f"timestamp: {ts}")
        print(f"subject_hash: {h['subject_hash']}")
        print(f"payload_hash: {h['payload_hash']}")
        print(f"merkle_root: {h['merkle_root']}")
        print(f"payment_hash: {h['payment_hash']}")
        print(f"checks: format_parse={checks['format_parse']} "
              f"issuer_signature={checks['issuer_signature']}")
        if "inclusion" in checks:
            print(f"checks: inclusion={checks['inclusion']}")
        if sig_note:
            print(f"NOTE: issuer_signature skipped - {sig_note}")
        if h["version"] == 3:
            print(f"work_hash: {h['payload_hash']} (0x03: work_hash = payload_hash)")
        else:
            print("note: 0x04 payload_hash is the binding hash sha256(work_hash|agent_sig|agent_pubkey); "
                  "work_hash comes from the receipt context")
        print(f"RESULT: {result}")
    return {"PASS": 0, "FAIL": 1}.get(result, 2)


def cmd_package(args) -> int:
    import verify_package  # same folder
    argv = [args.dir] + (["--json"] if args.json else [])
    return verify_package.main(argv)


def cmd_proof(args) -> int:
    import verify_inclusion  # same folder
    old = sys.argv
    sys.argv = ["verify_inclusion.py",
                "--leaf", args.leaf,
                "--proof", args.proof or "",
                "--index", str(args.index),
                "--root", args.root,
                "--tree-size", str(args.tree_size)]
    try:
        verify_inclusion.main()
        return 0  # main() exits through sys.exit; this line is unreachable in normal use
    except SystemExit as e:
        return int(e.code or 0)
    finally:
        sys.argv = old


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="aotrust_verify.py",
                                 description="Offline CLI verifier for AOTrust receipts (R09)")
    sub = ap.add_subparsers(dest="command", required=True)

    r = sub.add_parser("receipt", help="verify one PDR receipt offline")
    r.add_argument("pdr", help="base64 or hex PDR string, a file path, or - (stdin)")
    r.add_argument("--pubkey", default=None,
                   help="issuer Ed25519 public key, hex (default: built-in current notary key)")
    r.add_argument("--json", action="store_true", help="machine-readable report")
    r.add_argument("--leaf", default=None, help="inclusion: final leaf value, hex64")
    r.add_argument("--proof", default=None, help="inclusion: comma-separated proof hashes, hex64")
    r.add_argument("--index", type=int, default=None, help="inclusion: leaf index")
    r.add_argument("--root", default=None, help="inclusion: expected Merkle root, hex64")
    r.add_argument("--tree-size", type=int, default=None, help="inclusion: tree size")
    r.set_defaults(func=cmd_receipt)

    p = sub.add_parser("package", help="verify an evidence package (delegates to verify_package.py)")
    p.add_argument("dir", help="package directory (contains manifest.json)")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_package)

    c = sub.add_parser("proof", help="verify a Merkle inclusion proof only "
                                     "(delegates to verify_inclusion.py)")
    c.add_argument("--leaf", required=True)
    c.add_argument("--proof", default="")
    c.add_argument("--index", type=int, required=True)
    c.add_argument("--root", required=True)
    c.add_argument("--tree-size", type=int, required=True)
    c.set_defaults(func=cmd_proof)
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
