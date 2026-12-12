# KiberLabs Reproducible Benchmark & Red-Team Report

- **Generated (UTC):** `2026-12-12T20:37:32Z`
- **Suite Version:** `v0.1.0`
- **Runtime:** Python `3.15.2` on `Windows 11 (AMD64)` (`12` CPUs)

## 1. Performance & Zero-Lock Concurrency Benchmarks

| Workload | Ops | Throughput | p50 (ms) | p95 (ms) | p99 (ms) | Wall (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Margin Sieve (3-Stage Deterministic Filter) | 10,000 | **62,776.5 SKUs/sec** | 0.0136 | 0.0218 | 0.0330 | 159.30 |
| Lead Bot Bilingual NLU + WAL Dedup | 2,000 | **70,903.4 msgs/sec** | 0.0117 | 0.0201 | 0.0710 | 28.21 |
| Grounded RAG SQLite FTS5 BM25 | 1,000 | **4,644.8 queries/sec** | 0.1885 | 0.3667 | 0.7239 | 215.29 |
| FastAPI Gateway HMAC Auth + Rate Limit | 2,000 | **985,221.7 reqs/sec** | 0.0006 | 0.0007 | 0.0008 | 2.03 |
| SQLite WAL 50-Thread Concurrency | 2,000 | **394.6 ops/sec** | 0.0472 | 0.3247 | 2478.9362 | 5068.25 |
| Telegram Maintenance Manual FTS5 RAG | 1,000 | **2,089.7 queries/sec** | 0.4354 | 0.8233 | 1.3069 | 478.54 |
| Telegram 64-bit update_id 16-Thread WAL | 640 | **446.4 ops/sec** | 0.0416 | 0.4189 | 335.8459 | 1433.85 |

**SQLite WAL Verification:** `50` concurrent threads, `1,000` writes + `1,000` reads, `1,000` persisted rows, journal mode `WAL`, **`0` `database is locked` errors**.

**Maintenance 64-bit `update_id` WAL Verification:** `16` concurrent threads, `490` unique inserts + `150` duplicate replays blocked, `490` persisted rows, journal mode `WAL`, **`0` `database is locked` errors**.

## 2. Adversarial Red-Team Security Suite

**Overall Block Rate:** **155 / 155 (100.00%)** blocked in `799.52 ms` (`0` bypassed).

| Attack Category | Payloads | Blocked | Bypassed | Block Rate | Time (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SSRF & Cloud Metadata | 27 | 27 | 0 | **100.00%** | 0.953 |
| Path Traversal & Shell Injection | 22 | 22 | 0 | **100.00%** | 1.101 |
| FTS5 & SQL Injection | 32 | 32 | 0 | **100.00%** | 0.197 |
| Webhook Replay & HMAC Storms | 21 | 21 | 0 | **100.00%** | 794.071 |
| Invalid & Malformed Boundary Inputs | 20 | 20 | 0 | **100.00%** | 0.098 |
| MCP Tool-Poisoning, Prompt-Injection & SSRF | 33 | 33 | 0 | **100.00%** | 3.068 |

---
*Reproduce locally with zero external dependencies:* `pip install -e . && kiberlabs-bench`
