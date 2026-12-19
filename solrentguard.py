#!/usr/bin/env python3
"""
SolRentGuard — Non-Custodial Solana Rent Recovery & Empty ATA Inspector
=======================================================================
Scans any Solana address (Mainnet-Beta or Devnet) across both SPL Token and
Token-2022 programs to identify zero-balance Associated Token Accounts (ATAs)
locking SOL rent (~0.00203928 SOL each), categorizes dust/frozen/closeable
accounts, and constructs deterministic batch CloseAccount instruction plans.

Zero private keys touch this server. 100% read-only RPC + unsigned TX builder.
Built for Superteam Vietnam Build Station: Winter Challenge.
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
import time
from dataclasses import asdict, dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from curl_cffi import requests as cffi_req

if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"

RPC_ENDPOINTS = {
    "mainnet": "https://api.mainnet-beta.solana.com",
    "devnet": "https://api.devnet.solana.com",
}

BASE58_ALPHABET = set("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")
LAMPORTS_PER_SOL = 1_000_000_000
MAX_CLOSE_PER_TX = 20  # Safe compute-unit & tx-size cap per Solana transaction


@dataclass
class TokenAccountFinding:
    pubkey: str
    mint: str
    program: str  # "SPL-Token" | "Token-2022"
    program_id: str
    ui_amount: float
    raw_amount: str
    decimals: int
    lamports: int
    rent_sol: float
    state: str  # "initialized" | "frozen"
    category: str  # "closeable_empty" | "frozen_empty" | "active_balance"
    closeable: bool
    reason: str


def is_valid_solana_address(addr: str) -> bool:
    s = (addr or "").strip()
    return 32 <= len(s) <= 44 and all(ch in BASE58_ALPHABET for ch in s)


def rpc_call(rpc_url: str, method: str, params: list[Any], timeout: float = 20.0) -> Any:
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    r = cffi_req.post(
        rpc_url,
        json=payload,
        headers={"Content-Type": "application/json"},
        timeout=timeout,
        impersonate="chrome131",
    )
    if r.status_code != 200:
        raise RuntimeError(f"RPC HTTP {r.status_code}: {r.text[:160]}")
    data = r.json()
    if "error" in data and data["error"]:
        raise RuntimeError(f"RPC error: {data['error']}")
    return data.get("result")


def classify_token_account(
    pubkey: str,
    lamports: int,
    parsed_info: dict[str, Any],
    program_label: str,
    program_id: str,
) -> TokenAccountFinding:
    mint = str(parsed_info.get("mint") or "")
    tok_amt = parsed_info.get("tokenAmount") or {}
    raw_amount = str(tok_amt.get("amount") or "0")
    ui_amount = float(tok_amt.get("uiAmount") or 0.0)
    decimals = int(tok_amt.get("decimals") or 0)
    state = str(parsed_info.get("state") or "initialized").lower()
    rent_sol = round(lamports / LAMPORTS_PER_SOL, 8)

    is_zero = raw_amount == "0"
    is_frozen = state == "frozen"
    # Token-2022 accounts with withheld transfer fees cannot be closed until harvested
    extensions = parsed_info.get("extensions") or []
    has_withheld = False
    for ext in extensions:
        if isinstance(ext, dict) and ext.get("extension") == "transferFeeAmount":
            st_ext = ext.get("state") or {}
            if int(st_ext.get("withheldAmount") or 0) > 0:
                has_withheld = True

    if is_zero and not is_frozen and not has_withheld:
        cat, closeable, reason = "closeable_empty", True, "Zero balance & unlocked — safe to close and reclaim rent"
    elif is_zero and is_frozen:
        cat, closeable, reason = "frozen_empty", False, "Account is frozen by mint authority — cannot close"
    elif is_zero and has_withheld:
        cat, closeable, reason = "frozen_empty", False, "Token-2022 has withheld transfer fees — harvest before closing"
    else:
        cat, closeable, reason = "active_balance", False, f"Holds {tok_amt.get('uiAmountString', raw_amount)} tokens"

    return TokenAccountFinding(
        pubkey=pubkey,
        mint=mint,
        program=program_label,
        program_id=program_id,
        ui_amount=ui_amount,
        raw_amount=raw_amount,
        decimals=decimals,
        lamports=lamports,
        rent_sol=rent_sol,
        state=state,
        category=cat,
        closeable=closeable,
        reason=reason,
    )


def build_close_batches(owner: str, findings: list[TokenAccountFinding], batch_size: int = MAX_CLOSE_PER_TX) -> list[dict[str, Any]]:
    """Group closeable ATAs into safe batched Solana transaction plans (<= 20 CloseAccount ixs per TX)."""
    closeables = [f for f in findings if f.closeable]
    batches: list[dict[str, Any]] = []
    for idx in range(0, len(closeables), max(1, batch_size)):
        chunk = closeables[idx : idx + batch_size]
        reclaim_lamports = sum(c.lamports for c in chunk)
        est_fee_lamports = 5_000  # Base signature fee (0.000005 SOL)
        batches.append({
            "batch_index": len(batches) + 1,
            "instruction_count": len(chunk),
            "reclaim_lamports": reclaim_lamports,
            "reclaim_sol": round(reclaim_lamports / LAMPORTS_PER_SOL, 8),
            "estimated_fee_sol": round(est_fee_lamports / LAMPORTS_PER_SOL, 8),
            "net_gain_sol": round((reclaim_lamports - est_fee_lamports) / LAMPORTS_PER_SOL, 8),
            "instructions": [
                {
                    "program_id": c.program_id,
                    "instruction": "CloseAccount (opcode=9)",
                    "accounts": {
                        "account_to_close": c.pubkey,
                        "destination": owner,
                        "authority": owner,
                    },
                    "data_base64": base64.b64encode(bytes([9])).decode("ascii"),
                    "mint": c.mint,
                    "rent_sol": c.rent_sol,
                }
                for c in chunk
            ],
        })
    return batches


def scan_wallet(address: str, network: str = "mainnet", custom_rpc: str = "") -> dict[str, Any]:
    addr = address.strip()
    if not is_valid_solana_address(addr):
        raise ValueError("Invalid Solana Base58 address (expected 32-44 base58 chars).")

    net = network.lower().strip()
    rpc_url = custom_rpc.strip() or RPC_ENDPOINTS.get(net, RPC_ENDPOINTS["mainnet"])
    t0 = time.time()

    bal_res = rpc_call(rpc_url, "getBalance", [addr, {"commitment": "confirmed"}])
    sol_lamports = int((bal_res or {}).get("value") or 0)

    findings: list[TokenAccountFinding] = []
    for prog_label, prog_id in (("SPL-Token", TOKEN_PROGRAM_ID), ("Token-2022", TOKEN_2022_PROGRAM_ID)):
        res = rpc_call(
            rpc_url,
            "getTokenAccountsByOwner",
            [addr, {"programId": prog_id}, {"encoding": "jsonParsed", "commitment": "confirmed"}],
        )
        for item in (res or {}).get("value") or []:
            pk = str(item.get("pubkey") or "")
            acc = item.get("account") or {}
            lamports = int(acc.get("lamports") or 0)
            info = ((acc.get("data") or {}).get("parsed") or {}).get("info") or {}
            findings.append(classify_token_account(pk, lamports, info, prog_label, prog_id))

    closeable = [f for f in findings if f.closeable]
    frozen_empty = [f for f in findings if f.category == "frozen_empty"]
    active = [f for f in findings if f.category == "active_balance"]
    reclaim_lamports = sum(f.lamports for f in closeable)
    batches = build_close_batches(addr, findings)
    est_fees = len(batches) * 5_000
    net_lamports = max(0, reclaim_lamports - est_fees)

    # Sort closeable first so UI shows immediate savings at top
    findings.sort(key=lambda x: (0 if x.closeable else (1 if x.category == "frozen_empty" else 2), -x.lamports))

    return {
        "address": addr,
        "network": net,
        "rpc_url": rpc_url,
        "elapsed_ms": int((time.time() - t0) * 1000),
        "summary": {
            "sol_balance": round(sol_lamports / LAMPORTS_PER_SOL, 6),
            "total_token_accounts": len(findings),
            "closeable_empty_count": len(closeable),
            "frozen_empty_count": len(frozen_empty),
            "active_token_count": len(active),
            "reclaimable_sol": round(reclaim_lamports / LAMPORTS_PER_SOL, 6),
            "estimated_tx_count": len(batches),
            "net_reclaimable_sol": round(net_lamports / LAMPORTS_PER_SOL, 6),
            "health_score": _compute_health_score(len(findings), len(closeable), len(frozen_empty)),
        },
        "batches": batches,
        "accounts": [asdict(f) for f in findings],
    }


def _compute_health_score(total: int, closeable: int, frozen_empty: int) -> int:
    if total == 0:
        return 100
    waste_ratio = (closeable + frozen_empty) / max(1, total)
    return max(10, min(100, int(round(100 - waste_ratio * 85))))


WEB_UI_PATH = Path(__file__).resolve().parent / "index.html"


class SolRentHandler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_json(self, payload: dict[str, Any], code: int = 200) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            html_bytes = WEB_UI_PATH.read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self.end_headers()
            self.wfile.write(html_bytes)
            return
        if parsed.path == "/api/scan":
            qs = parse_qs(parsed.query)
            addr = (qs.get("address") or [""])[0]
            net = (qs.get("network") or ["mainnet"])[0]
            try:
                res = scan_wallet(addr, network=net)
                self._send_json({"ok": True, "data": res})
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, code=400)
            return
        if parsed.path == "/api/health":
            self._send_json({"ok": True, "service": "SolRentGuard", "version": "0.1.0"})
            return
        self._send_json({"ok": False, "error": "Not found"}, code=404)


def main() -> None:
    ap = argparse.ArgumentParser(description="SolRentGuard — Non-Custodial Solana Rent Recovery Inspector")
    ap.add_argument("--scan", default="", help="Solana wallet address to inspect via CLI")
    ap.add_argument("--network", default="mainnet", choices=["mainnet", "devnet"])
    ap.add_argument("--serve", action="store_true", help="Launch local Web Dashboard")
    ap.add_argument("--port", type=int, default=8791)
    args = ap.parse_args()

    if args.scan:
        res = scan_wallet(args.scan, network=args.network)
        print(json.dumps(res["summary"], indent=2, ensure_ascii=False))
        print(f"Close batches ready: {len(res['batches'])} (max {MAX_CLOSE_PER_TX} CloseAccount ixs/TX)")
        return

    if args.serve:
        srv = ThreadingHTTPServer(("127.0.0.1", args.port), SolRentHandler)
        print(f"SolRentGuard Web Dashboard live at http://127.0.0.1:{args.port}", flush=True)
        srv.serve_forever()
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
