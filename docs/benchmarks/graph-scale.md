# Graph scale and low-resource verification

Run the enforced Linux workload from the repository root with temporary storage.

```sh
PYTHONPATH=src .venv/bin/python scripts/bench_graph_scale.py \
  --sizes 1000,10000,100000 --seed 42 --warmup 1 --samples 3 \
  --budget 2000 --profile paired --storage tempfile --enforce --gate ci --json
PYTHONPATH=src .venv/bin/python scripts/bench_graph_scale.py --negative-control --gate ci
```

Each input service creates one implicit host. The last service and host belong to the diff action. The requested size counts both kinds of node. Throughput counts input findings per second. The timed query returns the first 100 service IDs and statuses in ID order. The harness checks those IDs against a separate full load, checks the service and total counts, and checks a second session for leakage. Timeline replay measures reading events. The separate SessionReplayer tests check canonical reconstruction.

The constrained run disables FTS5 and sqlite-vec before opening SQLite and sets a 512 KiB page cache, file-backed temporary storage, no memory mapping and one SQLite worker. Exact reads must still work. Semantic search returns an empty list when the vector index is unavailable. The SQLite settings do not enforce an OS memory ceiling.

RSS deltas start after fixture allocation. The ingest delta excludes subsequent full reads. The peak metric measures the increase in the process high-water mark, so repeated samples can reuse a previous peak. Compare fresh processes for independent peak measurements.

## Snapshot selection

The score accounts for schema, severity, status and matching objective terms. Ties prefer the smaller SHA-256 identity. The greedy pass charges at least one estimated token per finding, using serialized characters divided by four. It can leave budget unused. The small reference corpus requires at least 85% of exact knapsack utility to catch material ranking losses while allowing for indivisible findings. This tolerance applies only to that fixture.

The dedicated in-memory regression uses 100,000 services on two hosts, a 2,000-token budget, one warm-up and five timed samples. A separate traced run measures Python allocations. The paired benchmark uses a different distribution and temporary SQLite files.

## Thresholds

The strict M2 targets at 100,000 nodes are 2,000 input findings per second, less than 50 MB RSS growth, and p95 latency below 100 ms for query, 250 ms for diff and 1,000 ms for snapshot.

To account for shared virtualized CI runner variance (documented in `.agents/knowledge/invariants.md`), `.github/workflows/graph-scale.yml` enforces the calibrated `--gate ci` profile (`--enforce --gate ci`):

| Metric | Strict M2 Target (`--gate target`) | Calibrated CI Gate (`--gate ci`) |
| --- | ---: | ---: |
| Ingest throughput (p50) | ≥ 2,000/s | ≥ 1,200/s |
| 100k ingest RSS delta (max) | < 50 MB | < 50 MB |
| Query latency (p95) | < 100 ms | < 250 ms |
| Action diff latency (p95) | < 250 ms | < 500 ms |
| Snapshot latency (p95) | < 1,000 ms | < 1,500 ms |

The CI workflow exits non-zero when any non-exploratory threshold or correctness invariant is breached, and uploads the JSON report. It runs negative controls for low throughput, excess RSS, slow query, slow diff, wrong diff, slow snapshot, snapshot timeout and session leakage. Use `--enforce --gate target` to require strict M2 targets locally. One million nodes remains exploratory.

## Local verification on 2026-12-15

The Wave 2 checkout based on 79a98af ran on Linux x86-64, an Intel Core i7-9750H, Python 3.12.12 and SQLite 3.50.4. The paired run used the command above with zero warm-ups and one sample per profile. All six size and profile combinations passed count, projected ID, integrity and isolation checks. The timings below are individual observations. They cannot establish a percentile or a CI threshold.

| 100,000 graph nodes | Ingest findings/s | Ingest RSS change | Query | Diff | Snapshot | Timeline |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Baseline | 2,111 | 11.4 MiB | 1.4 ms | 4,241 ms | 609 ms | 709 ms |
| Constrained | 5,147 | 1.9 MiB | 1.6 ms | 4,853 ms | 648 ms | 727 ms |

The baseline process high-water mark increased by 481 MiB across the entire workload, including the explicit full load. The constrained profile ran second in the same process. Its high-water change cannot establish an independent peak. Both diff measurements exceeded the 250 ms target. The diff still reconciles state and reads the entire graph. Track the remaining hot paths under #38 and #39.

The separate in-memory snapshot test recorded 601, 610, 620, 634 and 770 ms in ascending order. Nearest-rank p95 was 770 ms. Peak Python allocation during the separate traced snapshot was 1.93 MiB. This result covers snapshot compilation only.

## Wave 3 local verification

On the same workstation, the branch based on 76fd466 used the command above with `--sizes 100000 --profile baseline --warmup 0 --samples 3 --storage tempfile`. The seed was 42. The baseline included local FTS5 and sqlite-vec indexing. Each sample used a fresh database. The writer cache budget was 16 MiB. The constrained profile overrides it.

| Measure | Observed | M2 target |
| --- | ---: | ---: |
| Median input findings per second | 2,158 | ≥ 2,000 |
| Maximum ingest RSS growth | 36.0 MiB | < 50 MB |
| Projected query p95 | 2.2 ms | < 100 ms |
| Action diff p95 | 63.7 ms | < 250 ms |
| Snapshot p95 | 715.7 ms | < 1,000 ms |

The largest process high-water increase was 323.4 MiB including the deliberately unbounded reference load. This exceeds the ingest-only memory budget when measured across the entire workload. Three samples give a nearest-rank p95 equal to the slowest sample. These local results do not establish CI variance or the performance of every graph shape.

The benchmark now compares the IDs returned in the action diff with the reference graph. Incorrect results or failed isolation checks fail the command even in advisory mode. Slow and incorrect diffs have separate negative controls. Latency and throughput remain advisory unless `--enforce` is selected.

## 0.1.5 constrained operation

On Linux x86-64 with an i7-9750H, Python 3.12.12 and SQLite 3.50.4, both profiles ran in separate processes with a 1 GiB virtual address space limit. Each process ran both sizes in order. The 10,000-node results below use three samples after one warmup. The p95 is the slowest sample.

| Profile | Findings/s, median | Projected query p95 | Action diff p95 | Snapshot p95 |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 3,029 | 1.4 ms | 19.7 ms | 145.2 ms |
| Constrained | 6,278 | 1.8 ms | 9.9 ms | 157.0 ms |

Both sizes passed ID equivalence, session isolation and SQLite integrity checks. Without either optional index, ranked search reported both missing indexes and returned the requested exact ID. The process limit bounds virtual memory. It does not model a machine with 1 GiB of physical RAM.

```sh
for profile in baseline constrained; do
  (ulimit -v 1048576
   OPENBLAS_NUM_THREADS=1 OMP_NUM_THREADS=1 PYTHONPATH=src .venv/bin/python scripts/bench_graph_scale.py \
     --sizes 1000,10000 --seed 42 --warmup 1 --samples 3 --storage tempfile --profile "$profile")
done
```

## Wave 5 / M2 exit verification (`dev@1374be6`)

On Linux x86-64 (Intel Core i7-9750H, Python 3.12.12, SQLite 3.50.4), `scripts/bench_graph_scale.py --sizes 1000,10000,100000 --seed 42 --budget 2000 --warmup 1 --samples 3 --profile paired --storage tempfile --snapshot-timeout 30 --enforce --gate target --json` passed all strict M2 targets across all 1k, 10k, and 100k baseline and constrained runs:

| 100,000 graph nodes (`dev@1374be6`) | Ingest p50 (findings/s) | Ingest RSS Δ | Query p95 | Diff p95 | Snapshot p95 | Strict M2 Target |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| Baseline | 2,085.4 | 9.66 MiB | 1.41 ms | 94.13 ms | 734.15 ms | All passed |
| Constrained | 4,198.1 | 0.03 MiB | 1.39 ms | 97.43 ms | 683.93 ms | All passed |

All 8 negative controls (`--negative-control --gate ci`) passed (`all_caught: true`).
