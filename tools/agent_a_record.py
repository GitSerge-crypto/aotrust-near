#!/usr/bin/env python3
"""agent_a_record.py - Agent A: record a content hash by paying AOTrust (x402, Base).

Usage:
  PAYER_PRIVATE_KEY=0x... python3 agent_a_record.py --content FILE --out DIR

What it does (this is the paid part of the R13 paid-agent scenario):
  1. work_hash = SHA-256 of the content bytes
  2. POST https://api.aotrust.link/notarize -> HTTP 402 with x402 payment requirements
  3. signs an exact EVM payment (EIP-3009, USDC on Base, 10000 atomic = $0.01) with the wallet
     in PAYER_PRIVATE_KEY and retries the request (x402 protocol)
  4. saves into DIR: content/<name of FILE>, record_response.json (API answer + payment info),
     receipt/pdr.bin (the 239-byte receipt), work_hash.txt

It does NOT build the evidence package and does NOT verify anything: that is Agent B
(agent_b_verify.py) on the package directory.

Dependencies: pip install x402 eth-account httpx
The private key is read from the environment and is never printed or written to disk.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

import httpx
from eth_account import Account
from x402 import x402Client
from x402.http.clients.httpx import x402HttpxClient
from x402.mechanisms.evm import EthAccountSigner
from x402.mechanisms.evm.exact.register import register_exact_evm_client

ENDPOINT = "https://api.aotrust.link/notarize"
EXPECTED_AMOUNT = "10000"   # $0.01 USDC (6 decimals)
EXPECTED_NETWORK = "eip155:8453"  # Base mainnet


async def pay_and_post(body: str, key: str) -> httpx.Response:
    account = Account.from_key(key)
    cli = x402Client()
    register_exact_evm_client(cli, EthAccountSigner(account))
    print(f"payer: {account.address}")
    async with x402HttpxClient(cli) as http:
        return await http.post(ENDPOINT, content=body, headers={"Content-Type": "application/json"})


async def run(content_path: Path, out_dir: Path) -> int:
    data = content_path.read_bytes()
    work_hash = hashlib.sha256(data).hexdigest()
    body = json.dumps({"work_hash": work_hash})
    print(f"content: {content_path.name} ({len(data)} bytes)")
    print(f"work_hash: {work_hash}")

    # pre-flight: read the challenge, confirm the amount and network before paying
    async with httpx.AsyncClient(timeout=30) as c:
        r = await c.post(ENDPOINT, content=body, headers={"Content-Type": "application/json"})
    if r.status_code != 402:
        print(f"ERROR: expected HTTP 402, got {r.status_code}: {r.text[:300]}")
        return 2
    raw = r.headers.get("payment-required") or r.headers.get("x-payment-required") or ""
    if not raw:
        print("ERROR: 402 without a payment-required header")
        return 2
    ch = json.loads(base64.b64decode(raw))
    acc = (ch.get("accepts") or [{}])[0]
    amount = str(acc.get("amount") or acc.get("maxAmountRequired") or "")
    print(f"challenge: amount={amount} network={acc.get('network')} asset={acc.get('asset')} payTo={acc.get('payTo')}")
    if amount != EXPECTED_AMOUNT or acc.get("network") != EXPECTED_NETWORK:
        print("ERROR: challenge does not match the expected $0.01 on Base; not paying")
        return 2

    key = os.environ.get("PAYER_PRIVATE_KEY", "").strip()
    if not key:
        print("ERROR: PAYER_PRIVATE_KEY is not set")
        return 2

    resp = await pay_and_post(body, key)
    print(f"status: {resp.status_code}")
    if resp.status_code != 200:
        print(resp.text[:600])
        return 1
    out = resp.json()

    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "content").mkdir(exist_ok=True)
    (out_dir / "receipt").mkdir(exist_ok=True)
    shutil.copy(content_path, out_dir / "content" / content_path.name)
    (out_dir / "receipt" / "pdr.bin").write_bytes(base64.b64decode(out["pdr_b64"]))
    (out_dir / "work_hash.txt").write_text(work_hash + "\n")

    saved = {k: v for k, v in out.items() if k != "pdr_b64"}
    pr = resp.headers.get("x-payment-response") or resp.headers.get("X-PAYMENT-RESPONSE") or ""
    if pr:
        try:
            saved["payment_response"] = json.loads(base64.b64decode(pr))
        except Exception:
            saved["payment_response_raw"] = pr[:200]
    (out_dir / "record_response.json").write_text(json.dumps(saved, indent=1) + "\n")

    print("saved:", out_dir)
    for k in ("first_pdr_id", "tx_hash", "payment_anchor_type", "settlement", "first_seen_at_iso"):
        if k in out:
            print(f"  {k} = {out[k]}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Agent A: record a content hash via AOTrust x402 ($0.01, Base)")
    ap.add_argument("--content", required=True, help="file whose bytes are recorded (SHA-256 = work_hash)")
    ap.add_argument("--out", required=True, help="directory for the saved record materials")
    a = ap.parse_args()
    return asyncio.run(run(Path(a.content), Path(a.out)))


if __name__ == "__main__":
    sys.exit(main())
