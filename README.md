# CITADLE (v0.1) — Simulated Distributed Edge IDS

A containerized 4-node intrusion detection simulation on Docker/WSL2 using Redis queues and incremental online machine learning (`river`) over the **CICIoT2023** flow dataset.

## Architecture

- **`pi-master` (`master-triage`)**: Streams chunked CICIoT2023 CSV flows (`float32`, non-finite values sanitized), drops `BENIGN` traffic, and routes attack flows into Redis lists with queue-length backpressure.
- **`pi-slave-1` (`spoofing-brute`)**: Consumes `queue:slave1` (`DNS_SPOOFING`, `MITM-ARPSPOOFING`, `DICTIONARYBRUTEFORCE`).
- **`pi-slave-2` (`ddos-web-mirai`)**: Consumes `queue:slave2` (DDoS, Mirai floods, and web/exploit traffic).
- **`pi-slave-3` (`dos-recon`)**: Consumes `queue:slave3` (DoS floods and reconnaissance traffic).
- **`redis-broker`**: Redis 7 Alpine broker on `citadle-net` with memory cap and LRU eviction.

## Online Learning Setup

All slave nodes run leak-free prequential ("test-then-train") evaluation (`predict_one` before `learn_one`) and save JSON reports under `runs/<RUN_TAG>/`:

- **Suites**: `trees_and_forests` (`HT`, `EFDT`, `AMF`, `ARF`) and `bagging` (`lbARF`, `lbAMF`).
- **Metrics**: Accuracy, Macro F1, average inference latency ($\mu\text{s}$), and average learning latency ($\mu\text{s}$).

## Benchmark Snapshot (`multi_3csv_20k`, 58,563 routed attack flows)

| Node | Role | Samples | Peak Accuracy | Best Macro F1 | Key Takeaway |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `pi-slave-1` | `spoofing-brute` | 637 | `0.6714` (`lbARF`) | `0.4211` (`lbARF`) | Smallest slice; tight accuracy/F1 spread |
| `pi-slave-2` | `ddos-web-mirai` | 46,732 | `0.8800` (`EFDT`)* | `0.5535` (`AMF`)* | Heavy skew lowers Macro F1; `EFDT` learning hit ~9.84 ms |
| `pi-slave-3` | `dos-recon` | 11,194 | `0.9300` (`EFDT`)* | `0.5479` (`AMF`)* | Flood dominance boosts accuracy; bagging ran ~617–738 µs/sample |

*\*From the `trees_and_forests` run; `bagging` metrics are stored in `runs/multi_3csv_20k_bagging/`.*

## Quick Start

1. Place preprocessed CICIoT2023 shards (`Merged01.csv`–`Merged03.csv`) in `./data/` (ignored by Git).
2. Start a benchmark run:

```bash
MAX_ROWS_PER_FILE=20000 MODEL_SUITE=trees_and_forests RUN_TAG=multi_csv_v1 docker compose up -d --build
