> Archived research report. Original paths and hashes describe the research workspace; see [publication scope](../../../docs/SEARCH-PROGRESS.md) and [provenance](../../../provenance/artifacts.json) for included files and publication hashes.

# Parallel scoring benchmark

Parallel workers substantially improve scoring on this computer. The existing scorer processes one guess at a time in a single native thread. This benchmark used an AMD Ryzen 7 4700U with 8 physical and 8 logical cores; the hardware inspection reported about 15.23 GiB usable RAM and 5.36 GiB available before implementation. Available memory was checked again before each trial.

## Fixed-input results

The same 1,024 previously scored guesses (512 seven-character cores plus terminal s and 512 eight-character cores) were evaluated with 1, 2, 4 and 8 independent workers. Each configuration ran twice, in forward then reverse order. Values below are means of the two trials; each worker had its own Python coordinator and single-threaded Rust scorer.

- **1 worker(s): 22.89 seconds scoring**, 24.51 seconds including startup/warmup/shutdown; 1.00x scoring speedup, 1.00x end-to-end speedup; 0.96 CPU cores used on average during scoring.
- **2 worker(s): 10.66 seconds scoring**, 12.10 seconds including startup/warmup/shutdown; 2.15x scoring speedup, 2.03x end-to-end speedup; 1.95 CPU cores used on average during scoring.
- **4 worker(s): 6.00 seconds scoring**, 8.14 seconds including startup/warmup/shutdown; 3.82x scoring speedup, 3.01x end-to-end speedup; 3.91 CPU cores used on average during scoring.
- **8 worker(s): 4.33 seconds scoring**, 7.72 seconds including startup/warmup/shutdown; 5.29x scoring speedup, 3.18x end-to-end speedup; 6.43 CPU cores used on average during scoring.

One worker used about one of the eight cores. Eight workers were fastest among the tested configurations: about 5.3x faster during scoring and 3.2x faster including setup and shutdown. Four workers delivered about 3.8x scoring speedup. For sustained batches, keeping workers loaded avoids repeating the startup cost. Four workers offer a lower-CPU alternative; eight are the current throughput choice for this tested workload.

## What was measured

- All workers were loaded and had completed one warmup query of each core length before the scoring start gate opened. These warmups are excluded from the scoring timer and included in end-to-end time.
- Each worker received balanced, disjoint pairs of seven- and eight-character cores. Every returned prompt mask and matched-target count was compared with the saved score. All 8,192 timed evaluations matched; warmup queries were also checked.
- No persistent score-cache lookup was used. DirectScorer kept only private in-memory metadata; original score files, caches and proof checkpoints were not modified.
- CPU usage sums Python worker and native child process CPU time during scoring. It is expressed as CPU-time seconds divided by scoring wall seconds; it is not a measurement of total computer utilization including other apps.
- A memory guard required 1.5 GiB available plus 350 MiB per worker before launching each trial. Actual peak RAM was not measured.
- Filesystem caches were warm. Background activity, power state, CPU temperature and frequency were not controlled. Two trials and this selected candidate set do not establish a universal scaling factor or a full-search runtime.
- Persistent cache-writing costs and candidate generation were outside this benchmark. A production parallel scorer should deduplicate centrally, assign disjoint work, and use coordinated or separate cache writers.

## Saved evidence and reproduction

The independent receipt audit passed: deterministic sample selection, all worker digests, timing and CPU arithmetic, and source/index/cache hashes agree. It reviewed the saved benchmark evidence without rerunning the timed workload.

- [result.json](result.json): averages, speedups, limits and per-trial evidence links.
- [plan.json](plan.json): exact selected candidate IDs, deterministic selection rule, source hashes, implementation identity and trial order.
- `trial-00.json` through `trial-07.json`: timings, CPU accounting and verified per-worker output digests.
- [validation.json](validation.json): independent receipt review, including source and sample bindings, shard digests and timing arithmetic. This review does not independently rerun the timed trials.

Run from the project root with a fresh output directory:

```powershell
python scripts/benchmark_parallel_scoring.py --output outputs/global-search-max8/parallel-scoring-benchmark-NEW
```

This is a performance benchmark over existing guesses. No new guess discovery or full search was launched, and the best known single remains `maras` at 154/993.
