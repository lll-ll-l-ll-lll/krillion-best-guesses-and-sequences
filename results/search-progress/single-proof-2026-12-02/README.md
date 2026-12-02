> Archived research report. Original paths and hashes describe the research workspace; see [publication scope](../../../docs/SEARCH-PROGRESS.md) and [provenance](../../../provenance/artifacts.json) for included files and publication hashes.

# Single-guess proof continuation

This continuation tightens the upper bound on the best compact guess across all
993 historical prompts. The objective is potential Deep-cut coverage under the
fixed full-Damerau correction model, with at most eight typed characters. It
does not change the matching rules, optimize a new sequence, or generate a
large variant archive.

The verified feasible baseline is `maras`, covering 154 prompts. Earlier work
already certified that normalized core lengths zero through six cannot exceed
154. The unresolved domains are normalized lengths seven and eight.

## Audited result of this continuation

`maras` remains the best verified single at **154/993**. The combined certified
upper bound fell from **905 to 758**, leaving an unresolved gap of **604**
prompts. This is still a loose ceiling; no string attaining 758 was found, and
these results do not establish that 154 is near the true optimum.

- Normalized lengths zero through six: upper bound **154**, already closed
  against improvement.
- Normalized length seven: upper bound **580**, with 209,304 pending regions,
  five independently scored exceptions and seven audited frontier passes.
- Normalized length eight: upper bound **758**, with 101,625 pending regions,
  no exceptions found and six audited frontier passes.

The final priority test selected 128 highest-bound parents per pass for three
passes at each length. It reduced the length-seven ceiling from 602 to 580 and
the length-eight ceiling from 794 to 758. Splitting a region can increase the
number of pending regions even while tightening its bound; those counts are
not progress percentages. Seven focused controller tests passed, and the
independent production audits replayed old and new receipt formats, preserved
unselected regions and rescored every exception and the baseline.

[result.json](result.json) pins the exact audits, immutable snapshots, source
and model identities. The final audit receipts are
[length seven](../proof-validation/single-frontier-proof-001-L7-audit-003.json) and
[length eight](../proof-validation/single-frontier-proof-001-L8-audit-001.json).
The six-string result remains 357/993, optimal only within its previously
evaluated pool. No search or audit process remains running.

## Why the previous residual shortcut needed improvement

The previous search gives weight zero to 75 prompts and weight one to the other
918. Every guess's full coverage is at most its residual coverage plus 75.
However, `marianas` has residual coverage 86 and full coverage 149. Consequently,
proving the residual maximum alone cannot establish a full upper bound of 154:
even an exact residual maximum of 86 would give only 161 after adding 75.

The earlier search remains valid and resumable. Its bound is simply too loose
for the desired conclusion. The completed length-six certificate is unaffected.

## Fixed-cutoff exception search

Keep the residual cutoff fixed at 79. Every guess below or at that cutoff has
full coverage at most 79 + 75 = 154. Enumerate every normalized core above the
cutoff and independently calculate its full prompt mask. A high-scoring
exception never raises the pruning cutoff: lower-scoring exceptions can still
cover different ignored prompts and must also be checked.

Once every region of a fixed length is closed, that length's upper bound is the
larger of 154 and the highest verified full exception score. While regions
remain unfinished, their residual upper bounds plus 75 must also be included.
The number of saved candidates and the number of pending regions are not
completion percentages.

The native search retains the alphabet from the complete relevant answer bank
before zero-weight filtering and does not discard locally equivalent character
branches. A character absent from the entire relevant bank can be mapped to an
included ordinary character without increasing its distance to any target, so
an in-alphabet guess dominates any potentially improving outside spelling.
This maximum-coverage argument does not enumerate every tied Unicode spelling.

## Certified alphabet bounds

The full alphabet introduces characters appearing only in ignored prompts.
They are absent from every positive-weight target and therefore obey the
already certified fixed-position absent-character bounds. A fresh independent
index scan verified absence across every relevant length, including L+2.
Adding those bounds preserves the full search domain and avoids unnecessary
work. The tables and their proof are in
single-threshold-bounds-001 (`original-workspace/outputs/global-search-max8/single-threshold-bounds-001/README.md`; historical reference, not bundled).

For normalized length seven and prefix `mar`, the complete exception search
found only `marianas` (149 full prompts), `martanas` (149), and `marmanas` (136).
Independent RapidFuzz rescoring verified every mask. This entire prefix region
therefore cannot beat 154. Applying the extended bounds reduced the same
benchmark from 12.81 seconds to 2.61 seconds with identical exceptions.

## Implementation and saved work

- `scripts/single_threshold_search.rs` enumerates above-cutoff exceptions and
  emits a disjoint unfinished-prefix frontier when its time allowance expires.
- `scripts/run_single_threshold_search.py` validates every emitted exception
  against the full index, pins source/model/binary/bound identities, replays
  checkpoint receipts, and executes disjoint native jobs with up to four workers.
  Validation, full scoring and checkpoint commits occur on one owner thread.
- `scripts/build_single_threshold_bounds.py` creates the audited full-alphabet
  bound extension.
- `scripts/audit_single_threshold_state.py` independently checks saved proof
  accounting and rescores full masks using RapidFuzz.
- `single-threshold-002/L7` and `single-threshold-002/L8` contain the audited
  exception-proof source checkpoints and their small local scoring caches.
  The latest continuation is in `single-frontier-proof-001/L7` and `L8`.
- `single-threshold-001/L7` preserves the initial bounded pilot before the
  full-alphabet bound extension. It is not silently merged with the newer proof.
- The older maximum-only checkpoints and prefix-bound refinements remain
  separate, valid evidence. A residual-only representative frontier cannot be
  reused as a complete full-coverage exception frontier.

Interrupted or failed jobs retain their original parent region. Successful
parallel siblings are committed before an error is reported. Every restart
replays the evidence rather than trusting a saved bound alone.

## Faster continuation without a variant archive

The derived search indexes retain every positive-weight target, its original
postings and source order, plus original targets that witness the complete
relevant alphabet. Full scoring still uses the original index. Independent
equivalence checks and six paired complete-prefix benchmarks found identical
exceptions, masks, node counts and pruning counts. Median index loading fell
from 0.637 to 0.142 seconds for length seven, and 0.662 to 0.183 seconds for
length eight; total benchmark runtime fell 23.6% and 12.8%, respectively.
These measurements apply to those benchmark jobs, not the entire search.
See the derived-index benchmark (`original-workspace/outputs/single-search-index-001/benchmark/result.json`; historical reference, not bundled).
`run_single_threshold_search_v2.py` can use these audited search-only indexes;
it preserves old original-index receipts rather than restarting the proof.

The prefix refiner shares distance calculations between pending regions. A
17.77-second length-seven refinement closed 1,165 of 2,772 input regions and
tightened that checkpoint's upper bound from 621 to 602. The frontier expander
then advances pending prefixes one character at a time. It buffers all children
of a parent before committing them; a timed-out parent stays pending in full.

Expanding the entire frontier creates too many shallow regions. The latest
controller therefore selects the highest-bound parents in bounded batches,
leaving every unselected region intact. Receipts pin the selected count and
the complete before/after frontier hashes. Replay accepts older whole-frontier
receipts and newer selected-parent receipts. An independent auditor checks
both and rescans every exception and the baseline against the complete index.

Relevant entry points are `run_single_frontier_proof.py`,
`single_frontier_expander.rs`, `audit_single_frontier_proof.py`, and
`test_single_frontier_proof.py`. Native fixture checks cover 22 Rust tests and
19 independent Python cases. Checkpoint/controller tests additionally cover
timeouts, failed-pass preservation, receipt replay and unselected regions.

## Resume the current checkpoints

Run from the project root, with one controller owning each output directory:

```powershell
python scripts/run_single_frontier_proof.py --output outputs/global-search-max8/single-frontier-proof-001/L7 --source-audit outputs/global-search-max8/validation/single-threshold-002-L7-state-audit-003.json --native-audit outputs/global-search-max8/validation/single-frontier-expander-independent-fixtures-001.json --refinement-audit outputs/global-search-max8/validation/single-threshold-L7-refinement-audit-001.json --passes 3 --seconds 15 --max-parents 128
python scripts/run_single_frontier_proof.py --output outputs/global-search-max8/single-frontier-proof-001/L8 --source-audit outputs/global-search-max8/validation/single-threshold-002-L8-state-audit-003.json --native-audit outputs/global-search-max8/validation/single-frontier-expander-independent-fixtures-001.json --passes 3 --seconds 15 --max-parents 128
```

After stopping the controllers, independently audit both directories with
`audit_single_frontier_proof.py --directory <directory> --output <new-audit.json>`.
Use new output names to preserve the older audited snapshots. Combine the
audited length-seven and length-eight bounds with the existing length-zero
through-six certificate. Retain source/model identity checks and the fixed
cutoff of 79; raising it after finding an exception would invalidate the
full-coverage exception argument.

## Completion condition

A global upper bound combines all normalized lengths. Existing certificates
cover zero through six; both long-length searches or other valid long-length
bounds must be included. A full upper bound of 154 proves the baseline optimal.
A larger certified bound quantifies the remaining possible improvement. An
unfinished search, a stable incumbent, or a candidate-pool optimum does not
establish global optimality.

See [the final result receipt](result.json) for the measured status of
this continuation. The published GitHub snapshot and the original source/index
are unchanged by these local proof runs.
