#!/usr/bin/env python3
"""agent_b_verify.py - Agent B: verify an evidence package offline (no AOTrust API).

Usage:
  python3 agent_b_verify.py [PACKAGE_DIR] [--json] [--rpc URL] [--account notary-node.near]

What it checks (only files inside the package):
  1. the package itself - tools/verify_package.py (inventory, PDR format, issuer signature,
     work_hash <-> PDR, leaf binding data, Merkle inclusion against anchor_root);
  2. content correspondence - for a plain 0x03 receipt, SHA-256 of the content bytes declared
     with role "content" must equal the PDR payload_hash (= work_hash);
  3. external anchor status, reported separately: anchor number, root, transaction; by default
     taken from proofs/anchor.json and marked OFFLINE-SUPPLIED (not re-checked by this script);
     with --rpc the script additionally calls get_root(seq) on the NEAR contract and reports
     CHAIN_MATCHED / CHAIN_MISMATCH.

Exit: 0 = PASS, 1 = FAIL, 2 = technical error. No AOTrust API is called (only the optional RPC).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import subprocess
import sys
import urllib.request
from pathlib import Path

REPORT_SCHEMA = "aotrust-agent-b-report/1.0"


def near_get_root(rpc: str, account: str, seq: int) -> str:
    body = json.dumps({
        "jsonrpc": "2.0", "id": "agent-b", "method": "query",
        "params": {"request_type": "call_function", "finality": "final",
                   "account_id": account, "method_name": "get_root",
                   "args_base64": base64.b64encode(json.dumps({"seq": int(seq)}).encode()).decode()},
    }).encode()
    req = urllib.request.Request(rpc, data=body, headers={"Content-Type": "application/json"})
    payload = json.load(urllib.request.urlopen(req, timeout=20))["result"]
    if payload.get("error"):
        raise RuntimeError(payload["error"])
    raw = bytes(payload["result"])
    if len(raw) == 32:
        return raw.hex()
    text = raw.decode("utf-8", "replace").strip().strip('"')
    if len(text) == 64:
        return text
    try:
        return json.loads(text)["root"].lower()
    except Exception:
        return text


def find_tools(pkg: Path) -> Path:
    for base in (pkg, *pkg.parents):
        t = base / "tools" / "verify_package.py"
        if t.is_file():
            return t
    raise SystemExit("ERROR: cannot find tools/verify_package.py above the package")


def main() -> int:
    ap = argparse.ArgumentParser(description="Agent B: verify an AOTrust evidence package offline")
    ap.add_argument("pkg", nargs="?", default=str(Path(__file__).resolve().parent))
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--rpc", default=None, help="optional NEAR RPC URL to re-check the anchor root on chain")
    ap.add_argument("--account", default="notary-node.near")
    a = ap.parse_args()
    display = a.pkg
    pkg = Path(a.pkg).resolve()

    vp = find_tools(pkg)
    proc = subprocess.run([sys.executable, str(vp), str(pkg), "--json"], capture_output=True, text=True)
    try:
        vp_report = json.loads(proc.stdout)
    except Exception:
        print("ERROR: verify_package.py did not return JSON:", proc.stdout[-300:], proc.stderr[-300:])
        return 2
    checks = dict(vp_report.get("checks") or {})
    package_ok = vp_report.get("result") == "PASS"
    notes = list(vp_report.get("notes") or [])

    # --- content correspondence (0x03: payload_hash = work_hash = SHA-256(content)) -----------
    manifest = json.loads((pkg / "manifest.json").read_text())
    pdr = (pkg / "receipt" / "pdr.bin").read_bytes()
    payload_hash = pdr[79:111].hex()
    version = pdr[0]
    content_files = [f["path"] for f in manifest.get("files", []) if f.get("role") == "content"]
    content_check = "NOT_APPLICABLE"
    content_detail = []
    if version == 3 and content_files:
        ok = True
        for rel in content_files:
            h = hashlib.sha256((pkg / rel).read_bytes()).hexdigest()
            same = h == payload_hash
            ok = ok and same
            content_detail.append({"file": rel, "sha256": h, "matches_payload_hash": same})
        content_check = "VALID" if ok else "INVALID"
    elif version != 3:
        notes.append("content correspondence checked for plain 0x03 receipts only")
    checks["content_correspondence"] = content_check

    # --- external anchor status, reported separately -----------------------------------------
    anchor = json.loads((pkg / "proofs" / "anchor.json").read_text())
    inc = json.loads((pkg / "proofs" / "inclusion.json").read_text())
    anchor_status = {
        "anchor_seq": anchor.get("anchor_seq"),
        "anchor_root": anchor.get("anchor_root"),
        "near_anchor_tx": anchor.get("near_anchor_tx"),
        "anchor_tx": anchor.get("anchor_tx"),
        "matches_inclusion_root": anchor.get("anchor_root") == inc.get("anchor_root"),
        "status": "OFFLINE-SUPPLIED",
    }
    if a.rpc:
        try:
            on_chain = near_get_root(a.rpc, a.account, int(anchor["anchor_seq"]))
            match = on_chain.lower() == str(anchor.get("anchor_root", "")).lower()
            anchor_status["status"] = "CHAIN_MATCHED" if match else "CHAIN_MISMATCH"
            anchor_status["on_chain_root"] = on_chain
            anchor_status["rpc"] = a.rpc
            anchor_status["account"] = a.account
        except Exception as e:  # noqa: BLE001 - report, do not crash
            anchor_status["status"] = "RPC_CHECK_FAILED"
            anchor_status["error"] = str(e)[:200]

    bad = "INVALID" in checks.values() or "MISMATCH" in checks.values() or not package_ok
    if anchor_status["status"] == "CHAIN_MISMATCH" or not anchor_status["matches_inclusion_root"]:
        bad = True
    result = "FAIL" if bad else "PASS"

    report = {
        "schema": REPORT_SCHEMA,
        "package": display,
        "checks": checks,
        "content": content_detail,
        "anchor": anchor_status,
        "notes": notes + [
            "PASS confirms: issuer signature, leaf binding, inclusion against the recorded root, and "
            "content correspondence (SHA-256). It does not establish that the anchor root was "
            "published independently (use --rpc), the truth of the content, or payment settlement.",
        ],
        "result": result,
    }
    if a.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Package: {display}")
        for k, v in checks.items():
            print(f"  {k:24s} {v}")
        print(f"  anchor: seq={anchor_status['anchor_seq']} root={str(anchor_status['anchor_root'])[:16]}... "
              f"near_tx={anchor_status['near_anchor_tx']} status={anchor_status['status']}")
        print(f"RESULT: {result}")
    return 0 if result == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
