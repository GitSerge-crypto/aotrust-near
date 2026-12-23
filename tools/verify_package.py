#!/usr/bin/env python3
"""verify_package.py: minimal offline verifier for an AOTrust evidence package (reference, v0.4).
Checks: inventory (sha256/sizes, no unlisted files), PDR format, notary signature with the key from
trust/issuer-key.json, manifest evidence vs receipt (work_hash, timestamp), leaf binding, and
Merkle inclusion against anchor_root. Reads only files inside the package; uses no network.
Usage: python3 verify_package.py <package_dir> [--json]
Exit: 0 = PASS, 1 = FAIL (profile), 2 = technical error (missing file/format).
Requires: pip install cryptography
"""
import sys, json, hashlib, struct, pathlib


def main(argv):
    flags = [a for a in argv if a.startswith("--")]
    args = [a for a in argv if not a.startswith("--")]
    if not args:
        print("usage: verify_package.py <package_dir> [--json]"); return 2
    pkg = pathlib.Path(args[0]); as_json = "--json" in flags

    try:
        man = json.loads((pkg / "manifest.json").read_text())
    except Exception as e:
        print(f"ERROR: cannot read manifest.json: {e}"); return 2

    out = {"package": str(pkg), "checks": {}}
    try:
        inv_ok, listed, missing = True, set(), []
        for f in man.get("files", []):
            listed.add(f["path"])
            p = pkg / f["path"]
            if not p.is_file():
                missing.append(f["path"]); inv_ok = False; continue
            b = p.read_bytes()
            if hashlib.sha256(b).hexdigest() != f["sha256"] or len(b) != f["size_bytes"]:
                inv_ok = False
        out["checks"]["inventory_consistency"] = "MATCHED" if inv_ok else ("MISMATCH:" + ",".join(missing) if missing else "MISMATCH")
        actual = {p.relative_to(pkg).as_posix() for p in pkg.rglob("*") if p.is_file()} - {"manifest.json"}
        out["checks"]["no_unlisted_files"] = "OK" if actual == listed else "UNLISTED:" + ",".join(sorted(actual - listed))

        pdr = (pkg / "receipt/pdr.bin").read_bytes()
        out["checks"]["pdr_format"] = "VALID" if (len(pdr) == 239 and pdr[0] == 3) else "INVALID"

        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        ik = json.loads((pkg / "trust/issuer-key.json").read_text())
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(ik["key"]["public_key"]))
        try:
            pub.verify(pdr[175:], struct.pack("<II175s", 2147484061, 175, pdr[:175]))
            out["checks"]["issuer_signature"] = "VALID"
        except Exception:
            out["checks"]["issuer_signature"] = "INVALID"

        ev = man.get("evidence", {})
        out["checks"]["work_hash_matches_pdr"] = ("VALID" if (pdr[79:111].hex() == ev.get("work_hash")
            and int.from_bytes(pdr[3:11], "little") == ev.get("timestamp_utc")) else "INVALID")

        incl = json.loads((pkg / "proofs/inclusion.json").read_text())
        ld = bytes.fromhex(incl["leaf_data_hex"])
        out["checks"]["leaf_binding"] = "VALID" if (len(ld) == 145 and ld[0] == 0x10
            and ld[33:65] == hashlib.sha256(pdr).digest()) else "INVALID"

        fn, sn = incl["anchor_index"], incl["anchor_size"] - 1
        root = hashlib.sha256(b"\x00" + ld).digest()
        for p in incl["merkle_path"]:
            p = bytes.fromhex(p)
            if (fn & 1) or fn == sn:
                root = hashlib.sha256(b"\x01" + p + root).digest()
                while fn != 0 and (fn & 1) == 0: fn >>= 1; sn >>= 1
            else:
                root = hashlib.sha256(b"\x01" + root + p).digest()
            fn >>= 1; sn >>= 1
        out["checks"]["merkle_inclusion"] = "VALID" if root.hex() == incl["anchor_root"] else "INVALID"
    except FileNotFoundError as e:
        out["checks"]["error"] = f"INPUT_UNAVAILABLE: {e}"
        out["result"] = "FAIL"
        out["note"] = "A file listed in the manifest is missing."
        print(json.dumps(out, ensure_ascii=False, indent=2) if as_json else out)
        return 1

    passed = all(v in ("VALID", "MATCHED", "OK") for v in out["checks"].values())
    out["result"] = "PASS" if passed else "FAIL"
    out["note"] = "PASS means signature, leaf binding and inclusion agree on the stated root; it is NOT proof that the root was published externally and NOT an assessment of content."
    if as_json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(f"Package: {pkg}")
        for k, v in out["checks"].items(): print(f"  {k:24s} {v}")
        print(f"RESULT: {out['result']}")
        print(out["note"])
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
