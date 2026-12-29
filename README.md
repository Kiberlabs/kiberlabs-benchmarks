# kiberlabs-benchmarks

[![CI](https://github.com/Kiberlabs/kiberlabs-benchmarks/actions/workflows/ci.yml/badge.svg)](https://github.com/Kiberlabs/kiberlabs-benchmarks/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](https://www.python.org/downloads/)
[![Zero Runtime Deps](https://img.shields.io/badge/runtime%20deps-0%20(stdlib)-10b981.svg)](pyproject.toml)

Reproducible performance, **50-thread & 16-thread SQLite WAL multi-thread contention**, and **165-payload Adversarial Red-Team Security** benchmark harness for [KiberLabs](https://kiberlabs.github.io) B2B automation engines.

- **Live Visual Dashboard:** [kiberlabs.github.io/benchmarks.html](https://kiberlabs.github.io/benchmarks.html)
- **Trust & Architecture Decisions (ADRs):** [kiberlabs.github.io/trust.html](https://kiberlabs.github.io/trust.html)
- **Interactive Fixed-Price SOW PDF Generator:** [kiberlabs.github.io/sow.html](https://kiberlabs.github.io/sow.html)


> **Public Evaluation Sandbox & Scope Note:** This repository contains the open reference core and deterministic `pytest` harness operating on in-memory synthetic workloads and adversarial payloads under the [MIT License](LICENSE). Production connectors (live anti-bot scrapers, WhatsApp/Telegram cloud webhooks, ERP/SAP & VIES adapters, and multi-tenant deployment manifests) are maintained in **KiberLabs Private Enterprise Repositories** and delivered under client SOW.
---

## Measured Reference Results (`v0.1.0`)

Generated directly by `runner.py` (`2026-12-29T00:40:13Z`, Python `3.15.2`, Windows 11 AMD64, 12 CPUs — full raw data in [`results/benchmark_report.json`](results/benchmark_report.json) and [`BENCHMARK_REPORT.md`](BENCHMARK_REPORT.md)):

| Workload | Ops | Measured Throughput | p50 (ms) | p95 (ms) | p99 (ms) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| **Margin Sieve** (3-Stage Deterministic Filter) | 10,000 | **50,746.0 SKUs/sec** | 0.0183 | 0.0224 | 0.0255 |
| **Lead Bot** Bilingual NLU + Durable WAL Dedup (25% Replays) | 2,000 | **1,163.3 msgs/sec** | 0.0592 | 0.0987 | 0.1567 |
| **Grounded RAG** SQLite FTS5 BM25 | 1,000 | **6,962.7 queries/sec** | 0.1635 | 0.1731 | 0.1871 |
| **In-Process Auth + Rate-Limit Core (No HTTP/ASGI)** | 2,000 | **995,470.6 reqs/sec** | 0.0006 | 0.0007 | 0.0009 |
| **SQLite WAL 50-Thread Concurrency** | 2,000 | **371.8 ops/sec** | 0.0465 | 0.1842 | 2474.4230 |
| **Telegram Maintenance Manual FTS5 RAG** | 1,000 | **2,798.6 queries/sec** | 0.3879 | 0.4537 | 0.4810 |
| **Telegram 64-bit `update_id` 16-Thread WAL** | 640 | **311.9 ops/sec** | 0.0320 | 0.1360 | 862.3588 |

- **SQLite WAL Multi-Thread Contention Test (0 SQLITE_BUSY crashes; measures real writer-serialization tail latency):** 50 concurrent threads (`1,000` writes + `1,000` reads -> `1,000` persisted rows, `0` `database is locked` errors, p99 `2474.4230 ms`) plus 16-thread 64-bit `update_id` WAL (`490` unique inserts + `150` duplicate replays blocked, `0` lock errors, p99 `862.3588 ms`).
- **Lead Bot Durable WAL Dedup:** `1,500` unique messages persisted + `500` duplicate replays blocked (per-message WAL commits, `0` LLM tokens).
- **Adversarial Red-Team Suite:** **165 / 165 (100.00%)** attack payloads deterministically blocked across 6 categories (`SSRF & Cloud Metadata`, `Path Traversal & Shell Injection`, `FTS5 & SQL Injection`, `Webhook Replay & HMAC Storms`, `Invalid & Malformed Boundary Inputs`, `MCP Tool-Poisoning, Prompt-Injection & SSRF`) with **0 bypasses**.

---

## Reproduce Locally (Zero External Runtime Dependencies)

```bash
git clone https://github.com/Kiberlabs/kiberlabs-benchmarks.git
cd kiberlabs-benchmarks
python -m pip install -e ".[dev]"

# 1. Run full pytest verification suite (including benign false-positive controls)
pytest -v

# 2. Generate fresh JSON + Markdown benchmark reports on your own hardware
kiberlabs-bench --json-out results/benchmark_report.json --md-out BENCHMARK_REPORT.md
```

---

## Architecture

- `src/kiberlabs_bench/guards.py`: Shared boundary guards (`validate_outbound_url`, `resolve_outbound_url`, `validate_safe_path`, `sanitize_fts5_query`, `ReplayGuard`, `validate_sku_payload`, `detect_prompt_injection`, `validate_mcp_tool_metadata`).
- `src/kiberlabs_bench/security_redteam.py`: 165-payload adversarial attack generator and evaluator across 6 threat classes.
- `src/kiberlabs_bench/runner.py`: High-resolution (`time.perf_counter_ns`) benchmark harness with nearest-rank percentile calculation, 50-thread SQLite WAL stress test, and JSON/Markdown report serialization.
- `.github/workflows/ci.yml`: Automated CI running on every `push`, `pull_request`, and weekly Monday schedule (`0 6 * * 1`) across Python `3.11` and `3.12`.

---

## License

[MIT](LICENSE) — Built by **KiberLabs Engineering** (*AI & Python Automation Studio*).
