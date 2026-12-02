> Archived research report. Original paths and hashes describe the research workspace; see [publication scope](../../../docs/SEARCH-PROGRESS.md) and [provenance](../../../provenance/artifacts.json) for included files and publication hashes.

# Selected-bank search with final x/z exclusion

The integrated, bounded pilot is complete. **`maras` remains the best verified
guess at 154/993.** Full optimization is unresolved, and no full-catalog
rollout has started. The earlier upper bound of 758 still applies because this
profile is a subset of the larger compact universe; this pilot did not tighten it.

## Scope and completeness

Final guesses omit x and z and contain at most eight typed Unicode characters.
The existing full unrestricted Damerau model, normalization and raw-length
allowance are unchanged. Original answer banks, targets containing x/z and
intermediate edit paths containing those characters are retained.

For each unresolved core length, 839 selected prompt banks leave 154 outside.
Any guess improving on 154 must hit a selected bank. The full anchor catalog
contains 116,350 length/target pairs: 52,639 for length 7 and 63,711 for length 8.
Searching all their eligible radius-two neighborhoods would preserve every
possible improvement. This pilot used 20 fixed anchors only.

Certified position bounds reject a final core only when its residual coverage
cannot exceed 79; at most 75 ignored prompts can then bring total coverage to 154.
Final no-x/no-z filtering follows the user's restricted objective. Per-chunk
deduplication and a bounded global score cache reduce repeated work. Eviction
causes rescoring, never a false claim that an unseen candidate was processed.

## Measured result

All 20 count-only neighborhoods finished, producing a sum of
**1,324,524 surviving guesses** in
**3.689 seconds** of native generation
(3.959 seconds summed process wall time).
These counts deduplicate within each neighborhood and can overlap across anchors.
Count-only measurements do not globally score their survivors or advance the
scored-search checkpoints.

The exact scored stream committed **40 chunks** and
**4,606 score visits**: 4,593 fresh
global scores and 13 reused results. Four anchor neighborhoods
were completely processed by the controller. Score calculation/cache handling
took **38.201 seconds**. The two bounded runs took
17.858 and 21.798 seconds,
excluding cache startup and audit/implementation time. The observed score-stage
rate was 120.6 visits/second for these inputs;
it is not a whole-catalog runtime forecast.

Full candidate arrays remained in RAM. Saved chunks contain counts, cursor
intervals, ordered digests and a small score-audit sample. Their exact survivors
can be regenerated from the pinned native binary, inputs and cursor interval.
The controller advances a cursor only after every emitted survivor is scored
or its identity-matched score is reused and committed.

## Separate whole-neighborhood bounds

The triangle-inequality census closes **8 of 20 anchor
balls** against beating 154. If a candidate lies within two edits of anchor A,
any answer it matches lies within four edits of A. The union of prompt postings
for those answers therefore bounds the entire anchor ball.

Those separate certificates have not modified the main controller's four
completed-anchor records. The 12 unclosed balls still contain a summed
**1,310,843 filtered survivors** before cross-anchor
deduplication. A greedy selection of mutually disjoint radius-two balls among
them proves at least **1,289,467 distinct surviving
guesses within this benchmark cohort**. Pairwise anchor distances and selected
cases are in [result.json](result.json). This lower bound is on candidate volume,
not on coverage or global runtime; the greedy packing need not be largest.

## Storage and verification

The survivor cache occupies 1,286,144 bytes and retains
4,593 results, within its 50 MiB main-file cap. The frozen
baseline cache separately occupies 14,589,952 bytes. Temporary
SQLite rollback-journal space is additional. No full variant archive is saved.

The largest native generator peak working set was
12,210,176 bytes during count-only measurements;
the scored chunks peaked at 4,599,808 bytes in their
generator processes. These are per-process measurements. A simultaneous
whole-pipeline RAM peak, including the global scorer and Python controller,
was not measured in these integrated runs.

The native tests, independent full-universe toy fixtures, controller/cache
failure tests and production audit are pinned in [result.json](result.json).
The [production audit](validation/production-independent.json) replayed all
40 chunk intervals and reconstructed all 4,606 score rows from the retained
cache. It independently rescored 64 saved witnesses plus the baseline against
the full index; it did not independently rescore all 4,593 fresh results.
All 20 count records were checked, with four complete count-only runs repeated.
All 20 triangle-bound unions were independently recomputed.

## Decision and reproduction

**Do not start the full rollout yet.** Generation is fast, but scoring remains
the measured bottleneck and substantial candidate volume survives the filters.
The next useful work is reducing or amortizing full-index scoring, or tightening
whole-ball bounds. The 20 anchors are not representative evidence for a global
runtime projection or a completion percentage.

From the project root, reproduce this report after the search is stopped:

```powershell
python scripts/report_anchor_filtered_search.py
```

A further bounded run can resume existing checkpoints:

```powershell
python scripts/run_anchor_filtered_search.py --phase run --schedule benchmark --max-chunks 20 --wall-seconds 60 --chunk-size 128
```

That command advances the benchmark schedule only. Preserve existing receipts
and rerun independent validation before publishing updated claims. The source,
old proof checkpoints, shared original cache and published GitHub snapshot
remain unchanged by this pilot.
