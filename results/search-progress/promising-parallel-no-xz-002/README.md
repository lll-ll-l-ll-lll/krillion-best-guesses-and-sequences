> Archived research report. Original paths and hashes describe the research workspace; see [publication scope](../../../docs/SEARCH-PROGRESS.md) and [provenance](../../../provenance/artifacts.json) for included files and publication hashes.

# Coverage-guided candidates with seven persistent workers

This batch did **not** improve `maras` at 154/993. Its best guess was **`marianas` at 149/993**. Every score uses all **993 historical prompt occurrences** and the immutable full Deep-cut index. This is a bounded discovery batch, not a proof that the best string has been found.

## Candidate construction

The builder used actual cached historical coverage to choose **288 parent strings** from three unchanged earlier caches. It selected 192 seven-character parents and 96 eight-character parents, ranked by coverage with two-letter-prefix diversity caps. It excluded all **48,320 previously evaluated `(normalized core, budget=2)` keys**, regardless of the saved query profile.

Novelty is limited to those three pinned cache snapshots, not every historical results-only receipt in the project. In particular, `marianas` at 149 had already appeared in the [earlier anchor benchmark](../anchor-benchmark-001/result.json), at `controls[1]`, outside those caches. The [historical overlap note](validation/historical-overlap-note.json) binds this known example; it is not a census of all earlier evaluations. Its score here is a repeat finding, not a newly discovered global result.

Parent coverage ranks proposals first. The earlier prompt-balanced positional, same-answer bigram/trigram and soft consonant/vowel model is reused unchanged as a secondary ranking heuristic; its features were not rebuilt. Single substitutions, adjacent swaps, cross-length insertions/deletions and seeded two-position substitutions produce bounded in-memory pools. Each saved candidate retains its exact mutation trace and strongest observed producing parent within those pools. Seed: **2026120202**.

The selected batch contains **8,000 seven-character cores plus terminal `s`** and **2,000 eight-character cores not ending in `s`**. These are all eight typed characters and therefore receive two edits. The final proposal alphabet is the 24 lowercase ASCII letters excluding `x` and `z`; this is narrower than the full compact no-x/z domain. All original answer targets and their characters remain in the scorer, including `x`, `z`, punctuation and non-ASCII characters.

Selected mutation families:

- Core length 7: 156 adjacent swaps, 2,808 single substitutions, 5,036 two-substitution proposals; 65 producing parents and 482 two-letter prefixes.
- Core length 8: 2,000 cross-length insertions; 30 producing parents and 303 two-letter prefixes.

All 2,000 eight-character candidates are insertions into stronger seven-character parents because the declared coverage-first ranking selected them. No conditional fallback was needed. The eight-character subset is therefore not a balanced comparison of mutation families.

The scoring model remains unchanged: lowercase, remove a leading whole-word The and whitespace, then remove one terminal `s`, once on each side. Unit-cost unrestricted Damerau distance allows insertion, deletion, substitution and adjacent swaps, including mixed edits. Raw lengths 1–4 / 5–7 / 8 receive 0 / 1 / 2 edits. Coverage counts a prompt once when any official Deep-cut target matches; it does not model which suggestion the live server would choose.

## Results

Top batch inputs, ordered by exact coverage and then raw spelling:

- `marianas`: **149/993**.
- `marainas`: **141/993**.
- `cartinas`: **138/993**.
- `marmanas`: **136/993**.
- `mardinas`: **133/993**.
- `sandaras`: **133/993**.
- `partinas`: **130/993**.
- `mareinas`: **129/993**.
- `marninas`: **129/993**.
- `pandanas`: **129/993**.

Per-length results:

- Core length 7: `marianas` at **149/993**; 8,000 batch inputs, 281 reached at least 100 prompts.
- Core length 8: `martinga` at **70/993**; 2,000 batch inputs, 0 reached at least 100 prompts.

There are **0 batch guesses above 154**. Best known after this batch: **`maras` at 154/993**. No sequence optimization or live-game tests were performed. The historical dataset is the entire objective; no future-question performance claim is made.

## Persistent scoring and checkpoints

Seven worker processes each loaded one native scorer and stayed alive across the batch. The coordinating process only validated, deduplicated, checkpointed and wrote the cache; it did not start an eighth native scorer. Work was assigned in tasks of 32 queries. There are **23 committed checkpoints: 22 of 448 inputs and a final 144**. A checkpoint advances only after every score has been validated and committed.

The receipts contain **10,000 fresh scores** and **0 cache reuses**. All 23 pool calls completed without a failed call. Recorded production identities and final query accounting:

- Worker 0: Python PID 19244, native PID 23608; **1,440 queries**; both processes exited.
- Worker 1: Python PID 8988, native PID 16408; **1,408 queries**; both processes exited.
- Worker 2: Python PID 22444, native PID 19496; **1,440 queries**; both processes exited.
- Worker 3: Python PID 22672, native PID 21668; **1,440 queries**; both processes exited.
- Worker 4: Python PID 2460, native PID 9620; **1,424 queries**; both processes exited.
- Worker 5: Python PID 22224, native PID 20364; **1,408 queries**; both processes exited.
- Worker 6: Python PID 8176, native PID 24488; **1,440 queries**; both processes exited.

The final run receipt confirms clean shutdown of all seven Python/native worker pairs. Source, index, model, scorer, generator, candidates, prior caches and implementation hashes are pinned in the generation and scoring plans. Prior files were checked unchanged after the run. New scores live in a separate cache with a 50 MiB main-file limit; the fixed 10,000-input evidence is also retained in JSON receipts.

## Measured time and storage

- Complete generation stage, including cache/input validation and saved metadata: **26.769 seconds**.
- Proposal pool construction within that generation stage: **7.929 seconds**.
- Persistent pool startup: **2.405 seconds**.
- Time inside pool scoring calls: **33.158 seconds**.
- Sum of checkpoint scoring stages, including central validation/cache work: **35.298 seconds**, **283.31 inputs/second**. This excludes pool startup/shutdown and checkpoint-file writing.
- Measured scoring session including pool lifecycle, cache work and checkpoints: **39.580 seconds**. This excludes preflight input checks, generation and independent audits.
- Independent generation audit: **15.782 seconds**; independent production audit: **29.859 seconds**.
- Saved batch files excluding this README: **36,657,828 bytes (36.66 MB; 34.96 MiB)** across 39 files. Reused indexes, prior caches and the prior feature model are outside this directory.
- New score cache: **2,580,480 bytes (2.58 MB; 2.46 MiB)**.

These timing components overlap where stated and should not all be added together. This batch differs from the earlier positional batch, so their elapsed times do not establish a controlled speedup ratio. The separate [fixed-input parallel benchmark](../parallel-scoring-benchmark-001/README.md) supplies the controlled comparison. No exhaustive variant archive was saved, and these measurements do not predict complete-search runtime.

## Independent validation

Both [generation](validation/generation-independent.json) and [production](validation/production-independent.json) audits passed for the exact saved artifacts. The generation audit's recorded scope is:

> Independently decoded all prior budget2 cache payloads, reconciled duplicate identities, reconstructed parent selection and verified every saved edit trace, novelty and heuristic score. Same-code bounded proposal replay exactly confirms retained strongest-parent provenance and selection; it is not a second independent proposal algorithm. Parent scores are checked against previously audited caches, not newly full-index rescored here. This is heuristic discovery, not a proof of optimality.

All 10,000 saved candidate/score identities and masks were reconciled with their checkpoint and cache records. The audit independently rescored **51 distinct inputs** against the full original index, including the baseline, top ten and fixed sampled candidates, covering **all seven production workers**. This is not a second full independent evaluation of every candidate. Additional focused evidence: [9 builder tests](validation/generation-tests.json), [5 controller tests](validation/controller-tests.json), plus [worker lifecycle tests](validation/pool-tests.json). The full seven-test worker-pool suite was rerun successfully against the final frozen implementation.

The production audit also verified stable worker identities, query/task accounting and clean shutdown across every checkpoint. It did not independently rerun performance timings or establish global optimality.

## Files and reproduction

- [generation.json](generation.json), [selected-parent-receipts.json](selected-parent-receipts.json) and [prior-evaluated-keys.json](prior-evaluated-keys.json): bounded proposal configuration, parent coverage/lineage and novelty snapshots.
- [candidates.jsonl](candidates.jsonl): all 10,000 fixed inputs, absent from the pinned cache snapshots, and their mutation traces.
- [scores.jsonl](scores.jsonl): exact coverage, prompt IDs/masks and worker provenance.
- [result.json](result.json): rankings, baseline comparison, timings and evidence bindings.
- [score-plan.json](score-plan.json), `score-chunks/` and `runs/`: immutable inputs, resumable checkpoints and pool lifecycle/accounting.
- `scores.sqlite`: separate scored-input cache.
- [reused feature model](../positional-candidates-no-xz-001/feature-model.json): frozen secondary proposal features.

Run from the project root. Generation requires a fresh destination; scoring can resume an unchanged batch. Recreating the same candidates requires the same pinned prior caches, code and feature model. Use a new directory if any of these change.

```powershell
New-Item -ItemType Directory -Path outputs/global-search-max8/promising-parallel-no-xz-NEW/validation
Copy-Item -LiteralPath outputs/global-search-max8/promising-parallel-no-xz-002/validation/generation-tests.json,outputs/global-search-max8/promising-parallel-no-xz-002/validation/controller-tests.json,outputs/global-search-max8/promising-parallel-no-xz-002/validation/pool-tests.json -Destination outputs/global-search-max8/promising-parallel-no-xz-NEW/validation
python scripts/build_promising_followup.py --output outputs/global-search-max8/promising-parallel-no-xz-NEW --seed 2026120202
python scripts/audit_parallel_promising_inputs.py --directory outputs/global-search-max8/promising-parallel-no-xz-NEW --output outputs/global-search-max8/promising-parallel-no-xz-NEW/validation/generation-independent.json
python scripts/run_parallel_promising_batch.py --output outputs/global-search-max8/promising-parallel-no-xz-NEW --workers 7
python scripts/audit_parallel_promising_batch.py --directory outputs/global-search-max8/promising-parallel-no-xz-NEW --output outputs/global-search-max8/promising-parallel-no-xz-NEW/validation/production-independent.json
python scripts/report_parallel_promising_batch.py --directory outputs/global-search-max8/promising-parallel-no-xz-NEW
```

The copied focused test receipts certify only their unchanged code bindings; rerun tests and record fresh receipts if the code changes. Both independent data audits run anew for the reproduced files. Old data-audit receipts cannot certify regenerated output automatically.

Key identities:

- Source SHA256: `9ae71de46997b48b8c1617f91b6a73e6254cdd63624c0cd5924df9a4f8b92557`.
- Index identity: `3f8bd879194f6aea957956cf9c77e9d32aa50a54ff01468d37e63ac6d4e1b6fa`.
- Model: `global-deepcut-full-damerau-max8-v1`.
- Generation receipt SHA256: `f58c4d93f2fa779e8bc03334f5dbcd0bcb182871dfb4bf3ef24f99be3f59fad1`.
- Result SHA256: `803fbc04ff1083f6122c8e93f4d15cbbd0c4a92c1d07d94f053d531b5fec3dba`.
- Production audit SHA256: `7d9b37056c1ef1b2a60bd2b2582b53f02d89cdfd968d198edc262eae3a07ad43`.
- Generation audit SHA256: `6179aa2dd7d8ff85d8c8e457a90a870eb6c1de7eeb951018c6e200c54dffdfd7`.
- Historical overlap note SHA256: `3195e19df12a88ae53288aedd4dc724e8a3e097bb1b96531e2b2328a727e1fed`.
- Earlier overlap-witness result SHA256: `a022909feaa7d8f4d7cb461b5a9b9130d27addc64a5ba25c3fb8378a8fced11a`.
- Report implementation SHA256: `8abf5ac2c7b97edab2dfbc5cdc37155071edeeb55fb3b0bda36b54feb7ddc62d`.

This result applies to the saved candidate batch. It neither exhausts the no-x/z domain nor proves global optimality. Before another discovery batch, the prior-key exclusions could also incorporate earlier results-only scored inputs to avoid repeats such as `marianas`. The previous proof checkpoints remain unchanged; no new GitHub publication was made. No further batch was launched here.
