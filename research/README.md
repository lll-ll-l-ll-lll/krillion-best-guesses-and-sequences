# Research code and saved search evidence

The normal [portable command line](../README.md#quick-start) remains `krillion.py`. This directory adds the source behind the later candidate-discovery, proof-bound and parallel-scoring work. It does not launch a search when installed or imported.

The original sources are in [`code/original/scripts/`](code/original/scripts/). All 58 files—51 Python files and seven Rust sources—are copied byte for byte from the research workspace. Local Python imports are included recursively. No executable, generated-variant archive, or duplicate answer index is included here. The original scripts preserve their original defaults, which refer to the research workspace rather than this repository's portable layout.

## Use the persistent scoring workers

[`code/score_with_workers.py`](code/score_with_workers.py) is a small publication adapter for the actual [`PersistentDeepcutPool`](code/original/scripts/persistent_deepcut_pool.py). It can score explicit guesses or a saved candidate file against the bundled complete answer index. It generates no candidates and does not read or modify the historical score caches. The original production controller is preserved separately.

This optional route requires **Windows, Python 3.11 or later, and a local Rust compiler**. The pool uses Windows Job Objects to clean up its Python/Rust children. Seven workers are the default; six are supported. The memory guard requires at least `(1,536 + 350 × workers)` MiB of available physical RAM—3,986 MiB for seven—before starting any workers. It does not silently reduce the worker count.

From the repository root, in PowerShell:

```powershell
python -m pip install -r requirements.txt
New-Item -ItemType Directory -Force runs/native | Out-Null
rustc --edition=2024 -O research/code/original/scripts/global_deepcut_scorer.rs -o runs/native/global_deepcut_scorer.exe
python research/code/score_with_workers.py --native runs/native/global_deepcut_scorer.exe --guess maras --guess marianas --output runs/new-worker-scores
```

The output directory must be new. `--index` defaults to `data/index`; `--native` is explicit. The pool loads that complete index once per worker and keeps the same processes for subsequent chunks. Tasks contain up to 32 queries; the adapter writes a checkpoint after each successful group of up to 448 results. The coordinator alone writes files. Equivalent `(normalized core, edit allowance)` inputs are scored once, keeping their first supplied spelling and position. All targets, including those containing x, z, punctuation or non-ASCII characters, remain in the scorer.

To independently rescore the saved second batch, use another new output directory:

```powershell
python research/code/score_with_workers.py --native runs/native/global_deepcut_scorer.exe --candidates results/search-progress/promising-parallel-no-xz-002/candidates.jsonl --output runs/second-batch-rescore
```

This command performs 10,000 full-index evaluations; it is optional. It reproduces modeled coverage for those saved inputs, not candidate generation or a global optimum. Timings will vary. A fresh native build has its own executable hash, so this adapter records a new identity and deliberately avoids reusing the old executable-bound caches.

Outputs are `inputs.json`, `plan.json`, per-chunk JSONL files, `progress.json`, `run.json`, and, only after successful scoring and shutdown, combined `results.jsonl`. The receipt contains native/index/code hashes, process identities and timings. Coverage counts measure historical prompts with at least one potential Deep-cut match; they are not observed game outcomes. The adapter is deliberately simpler than the original controller: it **does not resume interrupted runs**. Complete chunks remain inspectable after a failure, but a retry must use a new output directory. The original resumable controller and its tests are retained below.

## What the research sources do

| Source | Purpose |
| --- | --- |
| `persistent_deepcut_pool.py` | Persistent independent Python/Rust worker pairs, ordered results, identity checks, timeouts and owned-process cleanup. |
| `run_parallel_promising_batch.py` | Original resumable coordinator: deduplicates queries, commits one bounded SQLite score cache, then advances checkpoints. |
| `build_promising_followup.py` | Proposes guesses around previously scored strong parents using bounded edits and the positional model as a secondary signal. |
| `build_positional_candidate_pilot.py` | Prompt-balanced letters, same-answer pairs/triples, soft vowel/consonant patterns and diversified heuristic proposals. |
| `anchor_score_cache.py` | Exact core/budget memoization with one writer, identity checks, bounded storage and safe eviction. |
| `build_anchor_search_inputs.py`, `anchor_variant_benchmark.rs` | Selected-bank domain construction and bounded anchor-neighborhood feasibility measurement. |
| `anchor_filtered_stream.rs`, `run_anchor_filtered_search.py` | Full edit neighborhoods, final no-x/z filtering, certified prefilters, deterministic cursors and bounded score reuse. |
| `compute_anchor_triangle_bounds.py` | Whole-neighborhood coverage bounds using the distance triangle inequality. |
| `build_single_threshold_bounds.py`, `build_positional_character_bounds.py` | Conservative input-position bounds used in proof searches. |
| `single_threshold_search.rs`, `single_frontier_expander.rs`, `run_single_frontier_proof.py` | Threshold exceptions and resumable prefix-frontier refinement. |
| `audit_*.py`, `test_*.py`, `report_*.py` | Independent checks, focused fixtures and reporting used during the original research. |

`deepcut_no_substitution.py` is included because the full-rule scorer imports its normalization and typed-length helpers. Its older finite candidate generator is **not** used by the full-Damerau scorer. `global_deepcut_scorer.rs` provides that full edit-distance engine. The old no-substitution export is not needed to score the bundled index.

The proposal alphabet of 24 ASCII letters excluding x/z is a heuristic discovery restriction. It does not restrict the answer bank or establish exhaustive coverage of every allowed lowercase input. Proof frontiers, candidate-pool optimality and heuristic best-found scores remain distinct. See [the saved search progress](../docs/SEARCH-PROGRESS.md) and its evidence links for results and their limits.

## Fixture tests

The publication adapter has its own small tests:

```powershell
python -m unittest discover -s research/code -p test_publication_adapter.py -v
```

After compiling the scorer as above, this runner executes the self-contained test subset, including real native tiny-index worker equality, process reuse, failed-call cleanup, cache behavior, proposal features and controller checkpoint handling:

```powershell
python research/code/run_focused_tests.py --native runs/native/global_deepcut_scorer.exe
```

The test adapter supplies the compiled scorer path before importing the original tests; it does not modify their source files. Tests use temporary fixtures and do not run a full-index candidate search. The original `audit_*.py` programs and other reference tests may require historical inputs not installed at their original paths; this README does not promise that every reference file runs unchanged from a fresh clone.

## Original layout and replay limits

The portable index is sufficient for fresh exact scoring. The original generators, audits and resumable proof controllers also bind prior caches, metadata, manifests, native hashes, checkpoint snapshots and sometimes the raw upstream answer source. Their defaults follow this mapping:

| Original research path | Publication location or status |
| --- | --- |
| `scripts/<name>` | `research/code/original/scripts/<name>` for the included sources; compile binaries locally. |
| `outputs/global-deepcut-max8/index/` | `data/index/`, reused in place by the scoring adapter. |
| `outputs/global-deepcut-max8/coverage-cache.sqlite` | `data/coverage-cache.sqlite`, historical read-only cache. |
| `outputs/global-search-max8/<batch>/` | `results/search-progress/<batch>/` for exported compact evidence; not a restored writable checkpoint tree. |
| `3/.../krillion-answers.jsonl` | Original raw upstream source, not bundled; see [source provenance](../docs/SOURCES.md). |

Do not change a stored executable hash or rewrite a historical checkpoint merely to make an identity check pass. Published receipts may have machine-local paths adapted for reading; those publication copies are not automatically valid original-workspace replay inputs. Full continuation requires reconstructing and independently validating the expected inputs and starting a newly bound run, or restoring the exact original environment. The included code is available to inspect that procedure; no claim of one-command replay of the entire historical search is made.

The research dependency closure uses the Python standard library plus RapidFuzz, already pinned in the root `requirements.txt`. The source Rust programs use the standard library and can be compiled directly with `rustc`; no Cargo dependency download is required. The portable CLI and candidate-pool optimizer keep their existing dependencies and commands.
