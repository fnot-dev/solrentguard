#!/usr/bin/env python3
"""Unit tests for SolRentGuard v0.2 classification, Token-2022 edge cases, Base58, and wire TX serialization."""
import base64
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import solrentguard as srg


def _pubkey_from_int(n: int) -> str:
    """Deterministic 32-byte Base58 public key generator for wire-serialization tests."""
    raw = n.to_bytes(32, "big")
    val = int.from_bytes(raw, "big")
    chars = []
    while val > 0:
        val, rem = divmod(val, 58)
        chars.append(srg.BASE58_CHARS[rem])
    leading = len(raw) - len(raw.lstrip(b"\x00"))
    return ("1" * leading) + "".join(reversed(chars))


class TestSolRentGuard(unittest.TestCase):
    def test_address_validation(self):
        self.assertTrue(srg.is_valid_solana_address("vines1vzrYbzLMRdu58ou5XTby4qAqVRLmqo36NKPTg"))
        self.assertFalse(srg.is_valid_solana_address("0x1234567890"))
        self.assertFalse(srg.is_valid_solana_address("short"))

    def test_classify_empty_spl_closeable(self):
        f = srg.classify_token_account(
            pubkey="ATA1111111111111111111111111111111111111111",
            lamports=2_039_280,
            parsed_info={"mint": "Mint1", "state": "initialized", "tokenAmount": {"amount": "0", "uiAmount": 0.0, "decimals": 6}},
            program_label="SPL-Token",
            program_id=srg.TOKEN_PROGRAM_ID,
        )
        self.assertTrue(f.closeable)
        self.assertEqual(f.category, "closeable_empty")
        self.assertAlmostEqual(f.rent_sol, 0.00203928, places=8)

    def test_classify_frozen_and_withheld_token2022_blocked(self):
        frozen = srg.classify_token_account(
            pubkey="ATA2",
            lamports=2_039_280,
            parsed_info={"mint": "Mint2", "state": "frozen", "tokenAmount": {"amount": "0", "decimals": 6}},
            program_label="SPL-Token",
            program_id=srg.TOKEN_PROGRAM_ID,
        )
        self.assertFalse(frozen.closeable)
        self.assertEqual(frozen.category, "frozen_empty")

        t22 = srg.classify_token_account(
            pubkey="ATA3",
            lamports=2_157_600,
            parsed_info={
                "mint": "Mint3",
                "state": "initialized",
                "tokenAmount": {"amount": "0", "decimals": 9},
                "extensions": [{"extension": "transferFeeAmount", "state": {"withheldAmount": 42}}],
            },
            program_label="Token-2022",
            program_id=srg.TOKEN_2022_PROGRAM_ID,
        )
        self.assertFalse(t22.closeable)
        self.assertIn("withheld", t22.reason.lower())

    def test_batch_builder_splits_at_20(self):
        findings = [
            srg.classify_token_account(
                pubkey=f"ATA{i:02d}",
                lamports=2_039_280,
                parsed_info={"mint": f"Mint{i}", "state": "initialized", "tokenAmount": {"amount": "0", "decimals": 6}},
                program_label="SPL-Token",
                program_id=srg.TOKEN_PROGRAM_ID,
            )
            for i in range(45)
        ]
        batches = srg.build_close_batches("Owner11111111111111111111111111111111111111", findings)
        self.assertEqual(len(batches), 3)
        self.assertEqual([b["instruction_count"] for b in batches], [20, 20, 5])
        self.assertGreater(batches[0]["net_gain_sol"], 0.04)

    def test_compact_u16_encoding(self):
        self.assertEqual(srg.encode_compact_u16(0), b"\x00")
        self.assertEqual(srg.encode_compact_u16(20), b"\x14")
        self.assertEqual(srg.encode_compact_u16(128), b"\x80\x01")
        self.assertEqual(srg.encode_compact_u16(16383), b"\xff\x7f")

    def test_b58decode_32_known_programs(self):
        self.assertEqual(srg.b58decode_32("11111111111111111111111111111111"), b"\x00" * 32)
        self.assertEqual(len(srg.b58decode_32(srg.TOKEN_PROGRAM_ID)), 32)
        self.assertEqual(len(srg.b58decode_32(srg.TOKEN_2022_PROGRAM_ID)), 32)

    def test_unsigned_wire_tx_20_mixed_programs_fits_under_1232_mtu(self):
        owner = _pubkey_from_int((1 << 250) + 777)
        findings = [
            srg.classify_token_account(
                pubkey=_pubkey_from_int((1 << 250) + 1000 + i),
                lamports=2_039_280,
                parsed_info={"mint": "Mint", "state": "initialized", "tokenAmount": {"amount": "0", "decimals": 6}},
                program_label="SPL-Token" if i % 2 == 0 else "Token-2022",
                program_id=srg.TOKEN_PROGRAM_ID if i % 2 == 0 else srg.TOKEN_2022_PROGRAM_ID,
            )
            for i in range(20)
        ]
        batches = srg.build_close_batches(owner, findings)
        self.assertEqual(len(batches), 1)
        b0 = batches[0]
        self.assertTrue(b0["unsigned_tx_base64"])
        self.assertLessEqual(b0["wire_size_bytes"], srg.SOLANA_MAX_TX_BYTES)
        raw = base64.b64decode(b0["unsigned_tx_base64"])
        self.assertEqual(len(raw), b0["wire_size_bytes"])
        # 1 empty 64-byte signature slot + header [1, 0, 2] (both SPL-Token & Token-2022 readonly programs)
        self.assertEqual(raw[0], 1)
        self.assertEqual(raw[1:65], b"\x00" * 64)
        self.assertEqual(list(raw[65:68]), [1, 0, 2])

    def test_health_score_bounds(self):
        self.assertEqual(srg._compute_health_score(0, 0, 0), 100)
        self.assertLess(srg._compute_health_score(10, 8, 1), 40)


if __name__ == "__main__":
    unittest.main()
