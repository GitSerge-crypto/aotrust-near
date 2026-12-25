#!/usr/bin/env python3
"""conformance.py: offline conformance runner for the frozen reference vectors.

Usage:
    python3 tools/conformance.py [vectors-dir]        (default: ./vectors)

What it does:
  1. checks the integrity of the vector set against vectors/MANIFEST.sha256;
  2. for every reference (REF-*) recomputes the deterministic (class II) checks
     from the files of that reference and compares the result with
     expected_report.json -> expectations.validity[*].expected_status;
  3. checks that non-computable-offline expectations (network / pending) are
     stated as NOT_CHECKED or NOT_APPLICABLE (class IV rules of the set);
  4. prints a per-reference table and RESULT: PASS or FAIL.

This runner is NOT a new normative source. Normative rules:
  - verification: VERIFICATION-SPEC (7.0 steps, 7.2 bilateral, 7.3-7.4 CR1, 7.6 inclusion);
  - claims and limits: GUARANTEE-MATRIX; historical applicability: HISTORICAL-TRUST-POLICY;
  - CR1 leaf / node / merkle rules and the 1Click quote signing message are taken from
    the AOT-CR1 library (aotrust-confidential-receipts, MIT, (c) 2026 AOTrust) and
    vendored here so the runner is self-contained.

Dependencies: Python 3.10+ and `cryptography` (pip install cryptography) for the Ed25519
checks; without it the signature checks report SKIP and the set cannot PASS.
"""
from __future__ import annotations

import base64
import hashlib
import json
import struct
import sys
from pathlib import Path

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    HAVE_CRYPTO = True
except Exception:  # pragma: no cover
    HAVE_CRYPTO = False

# Constants of the AOTrust mainnet issuer and the 1Click provider key
# (see key history: docs.aotrust.link/key-history.html and keys.json v1.1).
NOTARY_PUBKEY_HEX = "490f51f23b993eacaff54fc977d9a7689ab7d4ae91504dc6cbdeadb2dbf1f462"
ONE_CLICK_PUBKEY_B58 = "reYaWhvwu8Jzo3WUM3zhn6VrhuMEF4eADL17qtRVifc"
NEP413_TAG = 2147484061

# ------------------------------------------------------------------ helpers

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def sha256_hex(b: bytes | str) -> str:
    return hashlib.sha256(b.encode() if isinstance(b, str) else b).hexdigest()


def frame(payload: bytes) -> bytes:
    """AOTrust signing frame: u32le(tag) | u32le(len) | payload."""
    return struct.pack("<II", NEP413_TAG, len(payload)) + payload


def ed25519_verify(pub: bytes, sig: bytes, msg: bytes) -> bool:
    if not HAVE_CRYPTO:
        return None  # unknown
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


def verify_merkle_rfc9162(leaf_hex: str, path: list[str], index: int, size: int,
                          root_hex: str) -> bool:
    """RFC 9162 section 2.1.3 inclusion proof (single-leaf path).

    Bounds: 0 <= index < size, size >= 1; a tree of size 1 has an empty path and
    root == leaf. After the fold the (fn, sn) counters must reach (0, 0): a path
    that is too short is not a proof.
    """
    if size < 1 or index < 0 or index >= size:
        return False
    if size == 1:
        return not path and leaf_hex.lower() == root_hex.lower()
    if not path:
        return False
    fn, sn = index, size - 1
    r = leaf_hex.lower()
    for p in path:
        p = p.lower()
        if fn % 2 == 1 or fn == sn:
            r = sha256_hex(b"\x01" + bytes.fromhex(p) + bytes.fromhex(r))
            while fn != 0 and fn % 2 == 0:
                fn //= 2
                sn //= 2
        else:
            r = sha256_hex(b"\x01" + bytes.fromhex(r) + bytes.fromhex(p))
        fn //= 2
        sn //= 2
    if fn != 0 or sn != 0:
        return False
    return r == root_hex.lower()


# ------------------------------------------- AOT-CR1 rules (vendored, MIT)

_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58decode(text: str) -> bytes:
    num = 0
    for ch in text:
        idx = _B58_ALPHABET.find(ch)
        if idx < 0:
            raise ValueError("invalid base58 character")
        num = num * 58 + idx
    raw = num.to_bytes((num.bit_length() + 7) // 8, "big") if num else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\x00" * pad + raw


def canon(v) -> str:
    return json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def cr1_leaf_hash(idx: int, key: str, value, salt: str) -> str:
    if not (isinstance(salt, str) and len(salt) == 32):
        raise ValueError("salt must be 32 lowercase hex characters")
    return sha256_hex(f"AOT-CR1:leaf:{idx}:{key}:{canon(value)}:{salt}")


def cr1_node_hash(left_hex: str, right_hex: str) -> str:
    return sha256_hex(f"AOT-CR1:node:{left_hex}{right_hex}")


def cr1_merkle_root(leaves: list[str]) -> str:
    level = list(leaves)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                nxt.append(cr1_node_hash(level[i], level[i + 1]))
            else:
                nxt.append(level[i])
        level = nxt
    return level[0]


def cr1_verify_proof(leaf_hex: str, proof: list[dict], root_hex: str) -> bool:
    cur = leaf_hex
    for step in proof:
        side, h = step.get("side"), step.get("hash")
        if not isinstance(h, str) or len(h) != 64:
            return False
        if side == "L":
            cur = cr1_node_hash(h, cur)
        elif side == "R":
            cur = cr1_node_hash(cur, h)
        else:
            return False
    return cur == root_hex


def _signed_request_subset(qr: dict) -> dict:
    rq = {}
    for k in ("dry", "swapType", "slippageTolerance", "originAsset", "depositType",
              "destinationAsset", "amount", "refundTo", "refundType", "recipient",
              "recipientType", "deadline"):
        if k in qr and qr[k] is not None:
            rq[k] = qr[k]
    for k in ("quoteWaitingTimeMs", "referral", "virtualChainRecipient",
              "virtualChainRefundRecipient", "customRecipientMsg"):
        if qr.get(k):
            rq[k] = qr[k]
    return rq


def _signed_quote_subset(qt: dict, dry: bool) -> dict:
    keys = ["amountIn", "amountInFormatted", "amountInUsd", "minAmountIn",
            "amountOut", "amountOutFormatted", "amountOutUsd", "minAmountOut"]
    if not dry:
        keys += ["depositAddress", "depositMemo", "deadline", "timeWhenInactive",
                 "timeEstimate", "refundFee", "withdrawFee"]
    out = {}
    for k in keys:
        v = qt.get(k)
        if not dry and k in ("depositAddress", "depositMemo", "deadline",
                             "timeWhenInactive", "timeEstimate", "refundFee",
                             "withdrawFee"):
            if v:
                out[k] = v
        elif k in qt and v is not None:
            out[k] = v
    return out


def one_click_signing_message(quote_response: dict) -> str:
    qr = quote_response.get("quoteRequest") or {}
    qt = quote_response.get("quote") or {}
    dry = bool(qr.get("dry"))
    payload = _signed_request_subset(qr)
    payload.update(_signed_quote_subset(qt, dry))
    if "timestamp" in quote_response and quote_response["timestamp"] is not None:
        payload["timestamp"] = quote_response["timestamp"]
    digest = hashlib.sha256(canon(payload).encode("utf-8")).digest()
    num = int.from_bytes(digest, "big")
    out = ""
    while num:
        num, rem = divmod(num, 58)
        out = _B58_ALPHABET[rem] + out
    pad = len(digest) - len(digest.lstrip(b"\x00"))
    return "1" * pad + out


def verify_one_click_quote(qr: dict, pubkey_b58: str = ONE_CLICK_PUBKEY_B58) -> bool:
    sig = qr.get("signature")
    if not isinstance(sig, str):
        return False
    if sig.startswith("ed25519:"):
        sig = sig[len("ed25519:"):]
    try:
        sig_b = _b58decode(sig)
        if len(sig_b) != 64:
            return False
        pub_b = _b58decode(pubkey_b58)
        res = ed25519_verify(pub_b, sig_b, one_click_signing_message(qr).encode("utf-8"))
        return bool(res)
    except (ValueError, TypeError, KeyError):
        return False


# ------------------------------------------------------------ vector access

def load_json(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def pdr_bytes(ref: Path) -> bytes | None:
    p = ref / "inputs" / "pdr_b64.txt"
    if p.is_file():
        return base64.b64decode(p.read_text().strip())
    for name in ("view.json", "full.json"):
        p = ref / "inputs" / name
        if p.is_file():
            j = load_json(p)
            a = j.get("anchor") or {}
            if a.get("pdr_b64"):
                return base64.b64decode(a["pdr_b64"])
    p = ref / "inputs" / "bilateral_docs_vector.json"
    if p.is_file():
        j = load_json(p)
        if j.get("pdr_b64"):
            return base64.b64decode(j["pdr_b64"])
    return None


def verify_doc(ref: Path) -> dict:
    """Best available 'verify response' snapshot of the reference (observed/)."""
    obs = ref / "observed"
    for name in ("verify.json", "pdr_verify_bc863884.json", "pdr_verify_88f40035.json",
                 "observed_2026-12-22.json"):
        p = obs / name
        if p.is_file():
            j = load_json(p)
            if "verify_docs_vector" in j:
                return j["verify_docs_vector"]
            return j
    for p in sorted(obs.glob("*.json")):
        return load_json(p)
    return {}


def parse_pdr(pdr: bytes) -> dict:
    return {
        "version": pdr[0],
        "sig_scheme": pdr[1],
        "payment_anchor_type": pdr[2],
        "timestamp_utc": struct.unpack("<Q", pdr[3:11])[0],
        "issuer_id": pdr[11:47].split(b"\x00")[0].decode(),
        "subject_hash": pdr[47:79],
        "payload_hash": pdr[79:111],
        "merkle_root": pdr[111:143],
        "payment_hash": pdr[143:175],
        "payload": pdr[:175],
        "sig": pdr[175:239],
    }


def run_ref(ref: Path) -> list[tuple[str, str, str]]:
    """Returns rows (check_id, computed|SKIP, note) matched against expectations."""
    rows: list[tuple[str, str, str]] = []
    expected = load_json(ref / "expected_report.json")
    checks = {c["check_id"]: c for c in expected["expectations"]["validity"]}
    pdr = pdr_bytes(ref)
    obs = verify_doc(ref)
    h = parse_pdr(pdr) if pdr and len(pdr) == 239 else None
    notary_pub = bytes.fromhex(NOTARY_PUBKEY_HEX)

    view = full = None
    if (ref / "inputs" / "view.json").is_file():
        view = load_json(ref / "inputs" / "view.json")
    if (ref / "inputs" / "full.json").is_file():
        full = load_json(ref / "inputs" / "full.json")
    bil = None
    if (ref / "inputs" / "bilateral_docs_vector.json").is_file():
        bil = load_json(ref / "inputs" / "bilateral_docs_vector.json")

    cr1 = view or full
    cr1_root = (cr1 or {}).get("merkle", {}).get("root") if cr1 else None

    def emit(cid: str, value: str, note: str = ""):
        rows.append((cid, value, note))

    for cid in checks:
        if cid == "format_parse":
            ok = bool(pdr) and len(pdr) == 239 and pdr[0] in (3, 4)
            emit(cid, "VALID" if ok else "INVALID")
        elif cid == "issuer_signature":
            if not h or h["sig_scheme"] != 1:
                emit(cid, "INVALID", "sig_scheme")
            elif not HAVE_CRYPTO:
                emit(cid, "SKIP", "cryptography not installed")
            else:
                ok = ed25519_verify(notary_pub, h["sig"], frame(h["payload"]))
                emit(cid, "VALID" if ok else "INVALID")
        elif cid == "work_hash_mapping":
            if not h:
                emit(cid, "INVALID")
            elif h["version"] == 3 and cr1_root is None:
                ow = obs.get("work_hash")
                if isinstance(ow, str) and ow:
                    ok = ow.lower() == h["payload_hash"].hex().lower()
                    emit(cid, "VALID" if ok else "INVALID", "0x03: work_hash == payload_hash (observed)")
                else:
                    emit(cid, "NOT_CHECKED", "0x03: no observed work_hash (INPUT_UNAVAILABLE)")
            elif cr1_root is not None:
                ok = cr1_root == h["payload_hash"].hex()
                emit(cid, "VALID" if ok else "INVALID", "0x03: root == payload_hash")
            else:
                emit(cid, "SKIP", "not computable for this input set")
        elif cid == "cr1_root_binding":
            emit(cid, "VALID" if cr1_root == h["payload_hash"].hex() else "INVALID")
        elif cid == "cr1_revealed_slot_proofs":
            try:
                ok = all(
                    cr1_verify_proof(cr1_leaf_hash(r["index"], r["key"], r["value"], r["salt"]),
                                     r["proof"], cr1_root)
                    for r in view["revealed"]
                )
            except Exception as e:  # noqa: BLE001
                ok = False
            emit(cid, "VALID" if ok else "INVALID")
        elif cid == "cr1_full_slot_commitments":
            try:
                leaves = [cr1_leaf_hash(s["index"], s["key"], s["value"], s["salt"])
                          for s in full["slots"]]
                ok = cr1_merkle_root(leaves) == cr1_root
            except Exception:  # noqa: BLE001
                ok = False
            emit(cid, "VALID" if ok else "INVALID")
        elif cid == "provider_signature":
            quote = None
            if full:
                s15 = [s for s in full.get("slots", []) if s.get("index") == 15]
                if s15:
                    quote = s15[0].get("value")
            if quote is None:
                emit(cid, "NOT_CHECKED", "slot 15 not disclosed (INPUT_UNAVAILABLE)")
            elif not HAVE_CRYPTO:
                emit(cid, "SKIP", "cryptography not installed")
            else:
                emit(cid, "VALID" if verify_one_click_quote(quote) else "INVALID")
        elif cid in ("bilateral_binding", "agent_signature"):
            # sources of the (work_hash, agent_sig, agent_pubkey) triple:
            #   1) inputs/bilateral_docs_vector.json (REF-005)
            #   2) inputs/agent_sig_b64.txt + observed work_hash + subject_hash (REF-007, rev3+)
            work_hash = agent_sig = agent_pub = None
            if bil:
                work_hash = bytes.fromhex(bil["work_hash"])
                agent_sig = base64.b64decode(bil["agent_sig_b64"])
                agent_pub = bytes.fromhex(bil["agent_pubkey"])
            elif h and obs.get("work_hash"):
                work_hash = bytes.fromhex(obs["work_hash"])
                agent_pub = h["subject_hash"]
                sig_file = ref / "inputs" / "agent_sig_b64.txt"
                if sig_file.is_file():
                    agent_sig = base64.b64decode(sig_file.read_text().strip())
            if work_hash is None or agent_sig is None or agent_pub is None:
                emit(cid, "SKIP", "agent_sig bytes are not included in this vector")
            elif cid == "bilateral_binding":
                val = sha256(work_hash + agent_sig + agent_pub)
                emit(cid, "VALID" if val == h["payload_hash"] else "INVALID")
            elif not HAVE_CRYPTO:
                emit(cid, "SKIP", "cryptography not installed")
            else:
                ok = ed25519_verify(agent_pub, agent_sig, frame(work_hash))
                emit(cid, "VALID" if ok else "INVALID")
        elif cid == "leaf_binding":
            leaf_hex = obs.get("leaf_data")
            if not leaf_hex:
                emit(cid, "NOT_CHECKED", "no leaf_data in the vector (INPUT_UNAVAILABLE)")
            else:
                ld = bytes.fromhex(leaf_hex)
                ok = (len(ld) == 145 and ld[0] == 0x10 and ld[33:65] == sha256(pdr))
                wh = obs.get("work_hash")
                if ok and isinstance(wh, str) and wh:
                    ok = ld[73:105].hex() == wh.lower()
                emit(cid, "VALID" if ok else "INVALID")
        elif cid == "merkle_inclusion":
            leaf_hex = obs.get("leaf_data")
            path = obs.get("merkle_path") or []
            root = obs.get("anchor_root")
            idx, size = obs.get("anchor_index"), obs.get("anchor_size")
            if (not (leaf_hex and root and idx is not None and size is not None)
                    or (not path and int(size) != 1)):
                emit(cid, "NOT_CHECKED", "no inclusion materials (INPUT_UNAVAILABLE)")
            else:
                leaf = sha256_hex(b"\x00" + bytes.fromhex(leaf_hex))
                ok = verify_merkle_rfc9162(leaf, path, int(idx), int(size), root)
                emit(cid, "VALID" if ok else "INVALID")
        elif cid == "content_correspondence":
            cf = None
            for p in sorted((ref / "inputs").glob("content.*")):
                if p.is_file():
                    cf = p
                    break
            if not h or cf is None:
                emit(cid, "NOT_CHECKED", "no content file in inputs/")
            elif h["version"] != 3:
                emit(cid, "NOT_APPLICABLE", "content correspondence is defined for plain 0x03 receipts")
            else:
                ok = sha256_hex(cf.read_bytes()) == h["payload_hash"].hex()
                emit(cid, "VALID" if ok else "INVALID")
        elif cid == "external_root":
            emit(cid, "SKIP", "offline: expectation is NOT_CHECKED (NETWORK_DISABLED)")
        elif cid == "payment_settlement":
            emit(cid, "SKIP", "offline: expectation is NOT_CHECKED or NOT_APPLICABLE")
        else:
            emit(cid, "SKIP", "unknown check_id (runner does not know it)")

    return rows, checks


def main(argv: list[str]) -> int:
    root = Path(argv[1]) if len(argv) > 1 else Path("vectors")
    if not (root / "MANIFEST.sha256").is_file():
        print(f"FAIL: {root}/MANIFEST.sha256 not found")
        return 2
    print(f"conformance: vectors = {root}")
    # 1. manifest
    bad = 0
    entries = 0
    listed: set[str] = set()
    for line in (root / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        digest, rel = line.split("  ", 1)
        entries += 1
        listed.add(rel)
        p = root / rel
        if not p.is_file() or sha256_hex(p.read_bytes()) != digest:
            bad += 1
            print(f"  MANIFEST MISMATCH: {rel}")
    actual = {str(p.relative_to(root)) for p in root.rglob("*")
              if p.is_file() and p.name != "MANIFEST.sha256"}
    extra = sorted(actual - listed)
    for rel in extra:
        print(f"  file not in MANIFEST: {rel}")
    print(f"  manifest: {entries} entries, mismatched={bad}, unlisted={len(extra)}")

    # 2. references
    total = failed = skipped = 0
    refs = sorted(d for d in root.glob("REF-*") if d.is_dir())
    for ref in refs:
        rows, checks = run_ref(ref)
        print(f"\n{ref.name}")
        for cid, value, note in rows:
            exp = checks[cid].get("expected_status")
            total += 1
            if value == "SKIP":
                skipped += 1
                # offline class rule: expected must be NOT_CHECKED / NOT_APPLICABLE
                if exp not in ("NOT_CHECKED", "NOT_APPLICABLE"):
                    failed += 1
                    print(f"  {cid:28s} SKIP                 expected={exp}  RULE-MISMATCH ({note})")
                else:
                    print(f"  {cid:28s} SKIP                 expected={exp}  ok (offline class) ({note})")
                continue
            if value == exp:
                print(f"  {cid:28s} {value:20s} expected={exp}  ok")
            else:
                failed += 1
                print(f"  {cid:28s} {value:20s} expected={exp}  FAIL ({note})")
    ok = (bad == 0 and not extra and failed == 0)
    print(f"\nchecked: {total}  failed: {failed}  skipped(offline/not computable): {skipped}")
    print("RESULT: PASS" if ok else "RESULT: FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
