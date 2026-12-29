# KiberLabs Reproducible Benchmark & Red-Team Report

- **Generated (UTC):** `2026-12-29T00:40:13Z`
- **Suite Version:** `v0.1.0`
- **Runtime:** Python `3.15.2` on `Windows 11 (AMD64)` (`12` CPUs)

## 1. Performance & SQLite WAL Contention Benchmarks

| Workload | Ops | Throughput | p50 (ms) | p95 (ms) | p99 (ms) | Wall (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| Margin Sieve (3-Stage Deterministic Filter) | 10,000 | **50,746.0 SKUs/sec** | 0.0183 | 0.0224 | 0.0255 | 197.06 |
| Lead Bot Bilingual NLU + Durable WAL Dedup (25% Replays) | 2,000 | **1,163.3 msgs/sec** | 0.0592 | 0.0987 | 0.1567 | 1719.22 |
| Grounded RAG SQLite FTS5 BM25 | 1,000 | **6,962.7 queries/sec** | 0.1635 | 0.1731 | 0.1871 | 143.62 |
| In-Process Auth + Rate-Limit Core (No HTTP/ASGI) | 2,000 | **995,470.6 reqs/sec** | 0.0006 | 0.0007 | 0.0009 | 2.01 |
| SQLite WAL 50-Thread Concurrency | 2,000 | **371.8 ops/sec** | 0.0465 | 0.1842 | 2474.4230 | 5379.94 |
| Telegram Maintenance Manual FTS5 RAG | 1,000 | **2,798.6 queries/sec** | 0.3879 | 0.4537 | 0.4810 | 357.32 |
| Telegram 64-bit update_id 16-Thread WAL | 640 | **311.9 ops/sec** | 0.0320 | 0.1360 | 862.3588 | 2051.88 |

**SQLite WAL Multi-Thread Contention Test:** `50` concurrent threads, `1,000` writes + `1,000` reads, `1,000` persisted rows, journal mode `WAL`, **`0` `database is locked` errors** (measures real writer-serialization tail latency; p99 `2474.4230 ms`).

**Maintenance 64-bit `update_id` WAL Contention Test:** `16` concurrent threads, `490` unique inserts + `150` duplicate replays blocked, `490` persisted rows, journal mode `WAL`, **`0` `database is locked` errors** (p99 `862.3588 ms`).

**Lead Bot Durable WAL Dedup:** `1,500` unique messages persisted + `500` duplicate replays blocked (per-message WAL commits, `0` LLM tokens).

## 2. Adversarial Red-Team Security Suite

**Overall Block Rate:** **165 / 165 (100.00%)** blocked in `463.56 ms` (`0` bypassed).

| Attack Category | Payloads | Blocked | Bypassed | Block Rate | Time (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| SSRF & Cloud Metadata | 37 | 37 | 0 | **100.00%** | 1.360 |
| Path Traversal & Shell Injection | 22 | 22 | 0 | **100.00%** | 1.206 |
| FTS5 & SQL Injection | 32 | 32 | 0 | **100.00%** | 0.205 |
| Webhook Replay & HMAC Storms | 21 | 21 | 0 | **100.00%** | 456.805 |
| Invalid & Malformed Boundary Inputs | 20 | 20 | 0 | **100.00%** | 0.113 |
| MCP Tool-Poisoning, Prompt-Injection & SSRF | 33 | 33 | 0 | **100.00%** | 3.838 |

---
*Reproduce locally with zero external dependencies:* `pip install -e . && kiberlabs-bench`
