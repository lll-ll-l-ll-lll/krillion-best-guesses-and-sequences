# Search progress through December 2, 2026

**The best known compact single guess remains `maras` at 154/993 prompts. The saved six-string sequence remains at 357/993.** Later work improved proof bounds, tested additional candidate proposals and made scoring parallel. It did not improve either headline result or prove a global optimum.

The objective is exact modeled coverage of all **993 historical prompt occurrences**. A prompt counts once if any official Deep-cut target is within the permitted correction distance. These are potential matches under the declared offline model, not measured live-game suggestion probabilities. Future-question prediction and statistical significance are not separate requirements for this finite-dataset objective.

## What is proved, and what is still open

The independently audited single-guess bound improved from an upper limit of 905 to **758**, with the verified lower bound still **154**. The remaining gap is 604 prompts. An upper bound is a ceiling from incomplete search, not the score of a known guess and not a prediction of the eventual optimum. See the [proof report](../results/search-progress/single-proof-2026-12-02/README.md) and [bound receipt](../results/search-progress/single-proof-2026-12-02/result.json).

The published proof summaries and audit receipts report bounds audited in the original local workspace. This smaller publication omits the large inherited search frontiers, checkpoints/pass-log chain and complete supporting bound-table dependency chain. The summaries are therefore **not a self-contained portable proof replay**: a public clone cannot independently reconstruct the upper bound of 758 from these summaries alone. The retained receipts preserve the reported result, its scope and original evidence identities.

| Normalized core length | Certified upper bound | Status |
| --- | ---: | --- |
| 0–6 | 154 | Cannot improve on the incumbent |
| 7 | 580 | Unresolved |
| 8 | 758 | Unresolved |

The bounds cover the declared compact eight-typed-character model. They also remain valid ceilings for its more restricted no-x/z subset. They do not establish that 154 is near the optimum. Counts of pending search regions are not completion percentages: splitting a region can increase those counts while making progress.

The saved sequence is:

```text
marlings → salas → chippers → mares → colouros → campoons
   151       221       261      297       330        357
```

Its coverage value is proved optimal **only within the original 49,490 evaluated compact inputs**. All 720 orders of that selected set were checked. The later single-guess batches described below have **not** been added to a new sequence optimization. Their existence does not extend the old pool-only proof to a larger pool or the whole input universe. The original [pool result](../results/pool-result.json) and [headline results](../results/best.json) retain that scope.

## Model and search restrictions

The correction model is unchanged: count typed Unicode codepoints before normalization; lowercase, remove a leading whole-word `the` and whitespace, then remove one terminal `s`. Apply normalization once to each original input/answer. Typed lengths 1–4, 5–7 and 8 allow zero, one and two unrestricted Damerau–Levenshtein edits respectively, including substitutions, insertions, deletions and adjacent swaps. Hidden aliases are not inferred. The [method documentation](METHOD.md) describes the model and conditional padding profile.

Recent discovery excludes `x` and `z` from **guesses**, not from answers. All original targets, including those containing x/z, punctuation or non-ASCII characters, remain available to the exact scorer. The two new 10,000-input batches go further: they propose only the **24 lowercase ASCII letters other than x/z**. This heuristic alphabet is narrower than the full compact no-x/z search domain.

Every input in those batches has eight typed characters and a two-edit budget. A seven-character normalized core is typed with an additional terminal `s`; an eight-character core is typed directly and must not end in `s`. Candidate generation is heuristic; scoring each selected candidate against the complete index is exact under the model. Exact scores do not make the candidate search exhaustive.

## Selected-bank feasibility and filtered pilot

The [selected-bank benchmark](../results/search-progress/anchor-benchmark-001/README.md) chooses **839 banks per unresolved core length**, leaving only 154 outside: any guess covering at least 155 prompts must therefore hit a selected bank. Its catalog has **116,350 length/target anchor pairs** across lengths 7–8; candidates still receive scores against all 993 prompts. The later [filtered no-x/z pilot](../results/search-progress/anchor-filtered-no-xz-001/README.md) combined proven rejection bounds, in-memory deduplication and a bounded score cache. Both were bounded experiments over **20 fixed anchors**, not a rollout of the full catalog. The filtered controller recorded 4,606 score visits and completed four neighborhoods. This did not improve the incumbent or tighten the global upper bound of 758. The saved evidence supports inspection of these pilots; it does not imply that all anchor neighborhoods were searched.

## Two additional candidate batches

| Batch | Candidate split | Best in batch | Exceeded 154? |
| --- | --- | --- | --- |
| Positional/co-occurrence pilot | 5,000 seven-character cores + `s`; 5,000 eight-character cores | `maranias`: 135/993 | No |
| Coverage-guided follow-up | 8,000 seven-character cores + `s`; 2,000 eight-character cores | `marianas`: 149/993 | No |

The [positional pilot](../results/search-progress/positional-candidates-no-xz-001/README.md) used prompt-balanced letter positions, same-answer pairs/triples and a soft consonant/vowel preference. Each prompt contributes equal total feature mass regardless of its answer-bank size. Position smoothing and feature scores guide proposals; they are neither valid edit alignments nor coverage estimates. Its eight-character-core subgroup topped out at `martiner`, 73/993. Generation took **27.605 seconds**, including feature construction; scoring took **200.256 seconds**. See its [result](../results/search-progress/positional-candidates-no-xz-001/result.json).

The [follow-up](../results/search-progress/promising-parallel-no-xz-002/README.md) selected **288 parents** using actual cached coverage, with prefix diversity limits. It reused the positional model as a secondary ranking heuristic, proposing substitutions, swaps and cross-length changes. It selected 5,036 two-substitution candidates, 2,808 single substitutions and 156 swaps for the seven-character-core group. All 2,000 eight-character candidates were insertions into stronger seven-character parents because the stated coverage-first ranking selected them; this is not a balanced comparison of mutation families. The subgroup winner was `martinga`, 70/993. See the [follow-up result](../results/search-progress/promising-parallel-no-xz-002/result.json).

### “New” is relative to pinned caches

The positional batch excluded **38,320** prior `(normalized core, edit budget=2)` keys from its pinned caches. The follow-up excluded **48,320** keys from three pinned caches, across all saved query profiles. Each batch contains 10,000 distinct keys absent from its specified snapshots.

That does **not** mean every input was being evaluated for the first time anywhere in this project. Some earlier proof and benchmark scores were saved only in result receipts, outside those caches. In particular, **`marianas` at 149 was already known** before the follow-up. Its appearance here is a repeat finding, not a newly discovered global result. The [historical overlap note](../results/search-progress/promising-parallel-no-xz-002/validation/historical-overlap-note.json) binds one known example; it is not an exhaustive census of historical overlap. The [single-proof receipt](../results/search-progress/single-proof-2026-12-02/result.json) also lists that earlier score among its exceptions.

A later discovery batch could extend the exclusion ledger to those results-only evaluations. No such further batch or sequence optimization is represented by this update.

## Parallel scoring

The research production controller now defaults to **seven persistent worker processes**, each with one native scorer. The coordinating process validates results and writes the cache; it does not launch an eighth native scorer. Workers stay loaded between tasks, avoiding repeated index-loading costs. This is the research workflow described in [research/README.md](../research/README.md), not a change to the portable `krillion.py` command interface.

For the follow-up's 10,000 inputs, the saved timings were:

| Measurement | Seconds | Scope |
| --- | ---: | --- |
| Complete generation | 26.769 | Includes loading, cache/input validation and saved proposal metadata |
| Pool startup | 2.405 | Starts and loads the seven workers |
| Pool scoring calls | 33.158 | Native scoring and worker communication |
| Checkpoint scoring stages | 35.298 | Includes central validation and cache work; excludes startup/shutdown and checkpoint-file writes |
| Measured scoring session | 39.580 | Includes pool lifecycle, cache work and checkpoints; excludes preflight checks, generation and audits |

These timings overlap; they are not all additive. All **10,000** inputs were freshly scored in **23 checkpoints**: 22 of 448 inputs, then 144. Saved worker identities and counts account for all queries, and all seven Python/native worker pairs shut down cleanly. Source files, previous caches and proof checkpoints remained unchanged.

A separate [fixed-input benchmark](../results/search-progress/parallel-scoring-benchmark-001/README.md) compared 1, 2, 4 and 8 workers on the **same 1,024 inputs**, with two trials per setting. Eight workers averaged **5.29× scoring speedup** over one worker, or **3.18× including startup/warmup/shutdown**. All 8,192 timed scores matched the saved masks and target counts. See the [benchmark result](../results/search-progress/parallel-scoring-benchmark-001/result.json).

That controlled comparison used an eight-core Ryzen 7 4700U, warm filesystem caches and uncontrolled background activity/temperature. It is not a universal scaling factor or a complete-search runtime estimate. Dividing the positional pilot's 200.256 seconds by the follow-up's 35.298 seconds would not establish a controlled speedup: the candidate sets and execution paths differ.

## Validation and published evidence

Both candidate batches have independent generation and production audit receipts. Every saved input, score mask and retained cache payload was reconciled. Each production audit independently rescored **51 distinct inputs** against the full index, including the baseline, top ten and a fixed sample. The follow-up sample covers **all seven production workers**. This sampled independent recomputation must not be described as a second independent rescore of all 10,000 inputs.

- [Positional production audit](../results/search-progress/positional-candidates-no-xz-001/validation/production-independent.json).
- [Follow-up generation audit](../results/search-progress/promising-parallel-no-xz-002/validation/generation-independent.json).
- [Follow-up production audit](../results/search-progress/promising-parallel-no-xz-002/validation/production-independent.json).
- [Parallel benchmark receipt audit](../results/search-progress/parallel-scoring-benchmark-001/validation.json), which reviewed saved timings and digests without rerunning the timed workload.

The later evidence is additive under `results/search-progress/`; it does not replace the original binary index, historical cache or original sequence proof. Source, model, candidate and implementation identities are recorded in the receipts. Publication provenance distinguishes original artifact hashes from any sanitized publication copies. Historical workspace paths and commands describe the research layout; consult the [research notes](../research/README.md) before attempting to replay those workflows from this smaller public repository.

No exhaustive variant archive was generated for these batches. The next unresolved question remains whether a better single input exists in the unsearched domain; neither bounded discovery batch closes that proof gap.
