#!/usr/bin/env python3
"""Unit tests for SolRentGuard classification, Token-2022 edge cases, and CloseAccount batching."""
import unittest
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import solrentguard as srg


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


if __name__ == "__main__":
    unittest.main()
