# SolRentGuard (`v0.2.0`) — Non-Custodial Solana Rent Recovery & Empty ATA Inspector

Built for **Superteam Vietnam — Build Station: Winter Challenge**.

Every time a Solana user swaps a memecoin, receives an airdrop, or tests a protocol, an Associated Token Account (ATA) is created locking `~0.00203928 SOL` in rent-exempt reserve. Even after selling 100% of the token, the empty ATA stays open forever unless explicitly closed.

**SolRentGuard** is a lightweight, 100% non-custodial tool (Web UI + CLI) that:
- Inspects **both** `SPL-Token` (`Tokenkeg...`) and `Token-2022` (`TokenzQd...`) accounts via Solana JSON-RPC with automatic multi-endpoint failover.
- Detects edge cases before building transactions: skips **frozen accounts** and **Token-2022 accounts with unharvested withheld transfer fees** (which would otherwise revert the entire batch!).
- **`v0.2.0` Wire Serializer:** Encodes deterministic **unsigned Legacy Solana Transactions (`unsigned_tx_base64`)** using Compact-u16 + Base58 serialization (`<= 20` `CloseAccount` opcode `9` instructions per TX, `~945–977 bytes`, strictly below Solana's `1,232-byte` packet MTU) ready for Phantom / Solflare `signAllTransactions`.
- Requires **zero private keys** on the server.

## Quickstart
```bash
# Run unit tests (8/8 passing)
python -m unittest test_solrentguard.py -v

# CLI live scan (Mainnet-Beta or Devnet)
python solrentguard.py --scan <SOLANA_ADDRESS> --network mainnet

# Launch local Web Dashboard (http://127.0.0.1:8791)
python solrentguard.py --serve --port 8791
```
