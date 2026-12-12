# KiberLabs Reproducible Benchmark & Red-Team Report

- **Generated (UTC):** `2026-12-12T15:38:59Z`
- **Suite Version:** `v0.1.0`
- **Runtime:** Python `3.15.2` on `Windows 11 (AMD64)` (`12` CPUs)

## 1. Performance & Zero-Lock Concurrency Benchmarks

| Workload | Ops | Throughput | p50 (ms) | p95 (ms) | p99 (ms) | Wall (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Margin Sieve (3-Stage Deterministic Filter) | 10,000 | **38,160.4 SKUs/sec** | 0.0257 | 0.0277 | 0.0320 | 262.05 |
| Lead Bot Bilingual NLU + WAL Dedup | 2,000 | **74,303.6 msgs/sec** | 0.0117 | 0.0181 | 0.0717 | 26.92 |
| Grounded RAG SQLite FTS5 BM25 | 1,000 | **6,438.9 queries/sec** | 0.1667 | 0.2086 | 0.3048 | 155.31 |
| FastAPI Gateway HMAC Auth + Rate Limit | 2,000 | **900,535.8 reqs/sec** | 0.0006 | 0.0007 | 0.0010 | 2.22 |
| SQLite WAL 50-Thread Concurrency | 2,000 | **212.6 ops/sec** | 0.0477 | 0.2480 | 2311.9541 | 9407.84 |
| Telegram Maintenance Manual FTS5 RAG | 1,000 | **2,663.8 queries/sec** | 0.3888 | 0.5000 | 0.6996 | 375.40 |
| Telegram 64-bit update_id 16-Thread WAL | 640 | **205.9 ops/sec** | 0.0348 | 0.2280 | 660.6007 | 3107.95 |

**SQLite WAL Verification:** `50` concurrent threads, `1,000` writes + `1,000` reads, `1,000` persisted rows, journal mode `WAL`, **`0` `database is locked` errors**.

**Maintenance 64-bit `update_id` WAL Verification:** `16` concurrent threads, `490` unique inserts + `150` duplicate replays blocked, `490` persisted rows, journal mode `WAL`, **`0` `database is locked` errors**.

## 2. Adversarial Red-Team Security Suite

**Overall Block Rate:** **155 / 155 (100.00%)** blocked in `1227.12 ms` (`0` bypassed).

| Attack Category | Payloads | Blocked | Bypassed | Block Rate | Time (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SSRF & Cloud Metadata | 27 | 27 | 0 | **100.00%** | 1.028 |
| Path Traversal & Shell Injection | 22 | 22 | 0 | **100.00%** | 1.324 |
| FTS5 & SQL Injection | 32 | 32 | 0 | **100.00%** | 0.201 |
| Webhook Replay & HMAC Storms | 21 | 21 | 0 | **100.00%** | 1221.389 |
| Invalid & Malformed Boundary Inputs | 20 | 20 | 0 | **100.00%** | 0.094 |
| MCP Tool-Poisoning, Prompt-Injection & SSRF | 33 | 33 | 0 | **100.00%** | 3.049 |

---
*Reproduce locally with zero external dependencies:* `pip install -e . && kiberlabs-bench`
