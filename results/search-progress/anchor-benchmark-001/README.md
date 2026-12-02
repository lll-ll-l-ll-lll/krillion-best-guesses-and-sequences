> Archived research report. Original paths and hashes describe the research workspace; see [publication scope](../../../docs/SEARCH-PROGRESS.md) and [provenance](../../../provenance/artifacts.json) for included files and publication hashes.

# Selected-bank feasibility benchmark

This is a bounded engineering benchmark for the best single compact Deep-cut
guess across all 993 historical prompts. It retains the eight-character raw
cap and the existing full unrestricted Damerau model. It does not establish
a new optimum or close any additional proof region.

[completion.json](completion.json) is the final audited status and binds the
unchanged result and analysis receipts. The benchmark output folder occupies
about 5.47 MB, including inputs, bounded samples, audit evidence and reports;
implementation binaries outside the folder are additional.

## Why these banks are sufficient for a future exact search

The verified baseline `maras` covers 154 prompts. Select any 839 of the 993
prompt occurrences: only 154 lie outside. A guess covering at least 155 must
therefore match an answer in at least one selected bank. Exhausting all valid
corrections around the selected banks' eligible targets includes every possible
improvement for that normalized length. Every candidate still needs scoring
against the complete 993-prompt index.

The builder selects the 839 banks with the fewest eligible normalized targets,
breaking ties by original prompt ID. Targets are deduplicated using their
original immutable index IDs. Selection is separate for core lengths seven
and eight. Shorter core lengths already have a no-improvement certificate.

- Length seven: 52,639 anchor targets, versus 494,565 globally eligible targets.
- Length eight: 63,711 anchor targets, versus 607,962 globally eligible targets.
- Full global alphabets are retained: 435 and 460 characters, respectively.
- Input files occupy 1,994,276 bytes; preparation took 6.49 seconds.

Removing banks from candidate generation does not remove them from scoring or
remove their unique characters from the alphabet. The source, model, baseline
and alphabet are pinned in [the input manifest](inputs/manifest.json).

## Fixed benchmark design

[plan.json](plan.json) was saved before generation or scoring. It selects two
anchors from each reachable target-length stratum, giving 20 cases. Selection
uses a fixed SHA256 ranking of the seed, core length and original target ID.

For each anchor the native generator explores every sequence of up to two
primitive insertions, deletions, substitutions or adjacent swaps. It filters
by final length and valid raw representation, deduplicates in RAM, and stops
after at most five seconds, 100,000 distinct valid candidates or five million
visited edit paths. These are hard benchmark caps, not search-completion rules.

Each case retains at most 128 deterministic hash-selected candidates from the
visited set. A capped case's sample represents only its visited portion. We
deduplicate those samples and score every retained input against the full
index. The existing validated scorer uses an in-memory SQLite cache; the shared
on-disk coverage cache is unchanged. The controls `maras` and `marianas` are
scored separately and recover 154 and 149.

Full generated neighborhoods are not exported. Files contain the compact
anchor inputs, bounded evaluation samples, their scores and benchmark receipts.

## Measured result

Generation visited **1,298,338 per-anchor distinct candidates** in **0.378
seconds** total wall time across the 20 native processes. These counts may
overlap between anchors. Eight neighborhoods completed; twelve reached the
100,000-candidate cap. No case hit its time or path limit.

The **2,202 distinct retained samples** took **17.227 seconds** to score against
all 993 prompts, approximately **128 queries per second**, excluding 0.845
seconds of scorer/membership loading. Their highest coverage was **51**. This
sample result is not the best result in the generated neighborhoods or the
selected-bank domain. The known best string remains `maras`, at **154/993**.

The generator's largest measured OS peak working set was **8.59 MB**. The
scorer's peak was **218.96 MB**, and the Python controller's was **73.93 MB**.
These are separate process peaks, not a measured simultaneous total. Storage
and RAM were manageable in this bounded run; scoring all emitted candidates
would be the principal bottleneck.

[result.json](result.json) pins each generation receipt and retains the exact
sample scores. The previous single-string proof interval remains **154–758**.

## Interpretation and next step

The selected-bank reduction is useful, but it does not by itself justify a
full run that scores every generated variant. Even just changing exactly two
positions of every same-length anchor creates **116,775,219,708 per-anchor
candidate visits** before deduplication or pruning.
Overlaps between anchors, previously proved bounds and shared calculations can
reduce that work, so it is not a lower bound on the best possible algorithm.

Applying the preexisting certified character bounds to the saved samples safely
rejects **1,897 of 2,202 (86.15%)**, leaving **305** for full scoring. The rejected
inputs have residual upper bounds at most 79; even adding all 75 ignored prompts
cannot exceed 154. This rejection uses a previously proved bound, not the
sample's observed score. The percentage describes only these saved samples and
does not estimate rejection across the whole candidate domain.

[analysis.json](analysis.json) contains the workload calculation, per-length
measurements and individually bound sample-filter results. It does not project
a whole-dataset runtime. The integrated filtered generation/scoring pipeline
has not yet been benchmarked.

The next experiment should combine the selected banks with the existing
certified pruning bounds, reject candidates that provably cannot beat 154
before full scoring, and measure the remaining workload. Keep full correction
rules and the global alphabet; exclude a candidate only with a valid bound.
Do not infer total runtime, global duplicate rates or optimality from this
small, capped benchmark. A full rollout has not started.

## Validation

Seven builder tests and six native generator tests passed. Independent checks
verified every anchor against all 2,212,709 original target records and checked
12 native fixture cases, including complete tiny universes and forced caps.
The production audit checked all 2,202 sampled inputs, independently regenerated
all eight completed benchmark neighborhoods and verified their exact counts
and hash samples. It independently rescored 67 full prompt masks, including
the controls, the sample winner and a fixed selection spanning every case.
All agreed. This is not an independent rescore of every sampled query.

See [the production audit](validation/production-independent.json),
[the input audit](validation/inputs-independent.json), and
[the generator audit](validation/generator-independent.json).
[The derived-analysis audit](validation/analysis-independent.json) independently
recomputed every sample's safe-rejection bound and the per-anchor workload
formulas. All benchmark and audit processes have exited.

## Implementation and reproduction

- `scripts/build_anchor_search_inputs.py`: immutable selected-bank inputs.
- `scripts/anchor_variant_benchmark.rs`: bounded native generation and sampling.
- `scripts/run_anchor_benchmark.py`: fixed plan, receipt checks, isolated global
  sample scoring and timing/memory records.
- `scripts/validate_anchor_benchmark.py`: independent input, generator and
  production checks.
- `scripts/analyze_anchor_benchmark.py`: derived measurements and application
  of the preexisting certified bounds to saved samples.

Run the builder into a fresh output directory, then the orchestrator against
that directory. Completed results are preserved rather than overwritten.
The orchestrator supports `--phase prepare`, `generate`, and `score`; interrupted
generation can reuse already verified per-case receipts. This benchmark does
not provide resumable exhaustive enumeration of a capped individual edit ball.

The unused initial plan is retained as
`plan-initial-before-controller-checks.json`; the operative `plan.json` pins
the controller after the independent review requested additional receipt checks.
