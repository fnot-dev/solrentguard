# SolRentGuard — Non-Custodial Solana Rent Recovery & Empty ATA Inspector

Built for **Superteam Vietnam — Build Station: Winter Challenge**.

Every time a Solana user swaps a memecoin, receives an airdrop, or tests a protocol, an Associated Token Account (ATA) is created locking `~0.00203928 SOL` in rent-exempt reserve. Even after selling 100% of the token, the empty ATA stays open forever unless explicitly closed.

**SolRentGuard** is a lightweight, 100% non-custodial tool (Web UI + CLI) that:
- Inspects **both** `SPL-Token` (`Tokenkeg...`) and `Token-2022` (`TokenzQd...`) accounts via standard Solana RPC.
- Detects edge cases before building transactions: skips **frozen accounts** and **Token-2022 accounts with unharvested withheld transfer fees** (which would otherwise cause batch close transactions to revert!).
- Packs closeable accounts into deterministic **unsigned `CloseAccount` batches** (capped at `20` instructions per transaction to stay safely under Solana's 1,232-byte TX limit and compute budget).
- Requires **zero private keys** on the server.

## Quickstart
```bash
# Run unit tests
python -m unittest test_solrentguard.py -v

# CLI live scan (Mainnet-Beta or Devnet)
python solrentguard.py --scan <SOLANA_ADDRESS> --network mainnet

# Launch local Web Dashboard (http://127.0.0.1:8791)
python solrentguard.py --serve --port 8791
```
