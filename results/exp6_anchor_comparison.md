# Experiment 6: First-Principles Anchoring Backend Comparison (N = 1,000 Signed Receipts)

All three backends were benchmarked on the exact same **N = 1,000 Ed25519-signed, hash-chained receipts** (10 epochs x 100 receipts for batched anchoring).

## 1. Side-by-Side Comparison

| Dimension | Local WORM (JSONL+fsync / SQLite WAL) | Transparency Log (RFC 6962 STH) | On-Chain LeaseRegistry.sol (Anvil EVM) |
|---|---|---|---|
| **Anchor / Write Time (1,000 receipts)** | 111.68 ms (JSONL) / 110.66 ms (SQLite) | 8.90 ms (10 STHs + 9 consistency proofs) | 213.74 ms (10 Anvil txs; 21.37 ms/tx) |
| **Verification / Read Time** | 110.46 ms (1,000 Ed25519 receipts) | 1.21 ms (10 STHs + 9 proofs) | 3.173 ms (eth_call isActive) |
| **Storage Footprint** | 659,390 B (JSONL) / 827,392 B (SQLite) | 4,957 B (STHs + proofs) | 1,328 B on-chain (hashes/counters only, 0 PII) |
| **Est. USD Cost (1,000 receipts, 10 epochs)** | $0.00 | $0.00 (self-hosted witness infra) | $0.23275 (L2 @ 0.05 gwei) / $46.55 (L1 @ 10 gwei) |
| **Equivocation Resistance** | None (compromised operator can rewrite/truncate) | Conditional (requires external witness quorum/gossip) | **Strong** (consensus-ordered public state, zero custom gossip) |
| **Atomic Revocation & Kill-Switch** | None | None natively (append-only log only) | **Native** (revokeLease + permissionless timeout + closeRevokedEpoch) |
| **Cross-Org Zero-Trust Audit** | Low | Medium-High | **High** |

## 2. Measured EVM Gas & Parameterized USD Cost Model

> **Parameterized Gas-Price Model (not live market quotes):** ETH = $3,000, Ethereum L1 = 10.0 gwei, L2 rollup (Base/Arbitrum) = 0.05 gwei.

| Contract Function | Measured Gas (Anvil) | Local Anvil Latency | Est. L2 Cost (0.05 gwei) | Est. L1 Cost (10 gwei) |
|---|---:|---:|---:|---:|
| `registerLease` | 150,539 | 22.63 ms | $0.022581 | $4.5162 |
| `anchorEpoch` (1st epoch) | 134,705 | 21.37 ms | $0.020206 | $4.0412 |
| `anchorEpoch` (subsequent mean) | 140,716 | 21.37 ms | $0.021107 | $4.2215 |
| `pingHeartbeat` | 36,590 | 17.08 ms | $0.005489 | $1.0977 |
| `revokeLease` | 76,450 | 17.04 ms | $0.011468 | $2.2935 |
| `closeRevokedEpoch` | 153,255 | 17.96 ms | $0.022988 | $4.5977 |
| **Full 1,000-Receipt Run (1 reg + 10 epochs)** | **1,551,685** | **213.74 ms** | **$0.23275** | **$46.55** |
