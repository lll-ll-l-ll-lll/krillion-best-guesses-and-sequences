> Archived research report. Original paths and hashes describe the research workspace; see [publication scope](../../../docs/SEARCH-PROGRESS.md) and [provenance](../../../provenance/artifacts.json) for included files and publication hashes.

# Positional-frequency candidate pilot

The first positional-frequency batch did **not** improve the existing `maras` baseline of 154/993. Its best new guess was **`maranias` at 135/993**. This outcome does not establish that another frequency-based batch could not help.

This is a single-guess discovery experiment across **all 993 historical prompt occurrences**. It tests the user's idea of combining common letters at different positions, same-answer letter sequences and consonant/vowel preferences. Every candidate receives an exact full-index score under the existing offline model. The proposal heuristic itself is not a coverage calculation or a proof of optimality.

## Model and candidate scope

Normalize once: lowercase, remove a leading whole-word The and whitespace, then remove one terminal `s`. Unit-cost unrestricted Damerau distance includes insertion, deletion, substitution and adjacent transposition, including mixed edits. The raw-length allowance is 0/1/2 edits for lengths 1–4 / 5–7 / 8. This batch uses eight typed characters throughout, so every candidate receives two edits.

- **5,000 seven-character cores plus terminal `s`**: the suffix is removed during normalization, leaving a seven-character core.
- **5,000 eight-character cores**: these do not end in `s`, and are typed directly.
- The proposal alphabet contains **24 lowercase ASCII letters**, excluding `x` and `z`. This is narrower than the full no-x/z compact domain, which also admits punctuation and other characters.
- The answer index retains every eligible target, including answers containing `x`, `z` or non-ASCII characters. Each prompt counts once if any official Deep-cut target can match.

The 10,000 `(normalized core, edit budget)` keys are unique and absent from the prior cache snapshots pinned in [generation.json](generation.json). "New" refers to those snapshots. Earlier short-core certificates already rule out improvement on 154 for normalized lengths 0–6; this pilot focuses on unresolved core lengths 7–8.

## How proposals were constructed

For each core length, an answer contributes the sum of `1 / eligible-target-count` over its prompt memberships. Thus each prompt with eligible answers contributes one unit of total mass, regardless of bank size. Same-answer positional bigrams and trigrams retain co-occurrence information; separate letters from unrelated answers are not treated as an observed sequence.

Features are smoothed across offsets from −2 to +2 and combined with a soft consonant/vowel-bigram preference. This smoothing is a heuristic for shifts, not an exact edit alignment. All target characters contribute position information; pair/triple grams outside the 24-letter proposal alphabet retain aggregate other-mass rather than silently removing their answer records. The consonant/vowel model also retains an "other character" class.

Conditioned beam proposals and seeded weighted sampling provide several routes into the candidate pool. Two-letter-prefix caps preserve some diversity before selecting 5,000 candidates per length. Exact weights, smoothing, sampling temperatures, limits, prior-key exclusions and source hashes are in [generation.json](generation.json) and [feature-model.json](feature-model.json). The seed was **2026120201**.

## Results

Best new candidates, ordered by coverage and then raw spelling for reporting ties:

- `maranias`: **135/993**.
- `maraines`: **133/993**.
- `mandanas`: **132/993**.
- `sangaras`: **131/993**.
- `samarias`: **130/993**.
- `marangas`: **125/993**.
- `malanias`: **124/993**.
- `malarias`: **123/993**.
- `marrines`: **122/993**.
- `salarias`: **120/993**.

Per-length results:

- Core length 7: `maranias`, **135/993**; 5,000 candidates, 82 reached at least 100 prompts, 0 exceeded 154.
- Core length 8: `martiner`, **73/993**; 5,000 candidates, 0 reached at least 100 prompts, 0 exceeded 154.

The batch contains **0 guesses above 154**. Best known after this pilot: **`maras`, 154/993**. These are potential historical Deep-cut matches under the chosen model; they are not measured server-selection probabilities. No sequence optimization was performed.

## Timing and storage

- Feature construction: **22.781s**.
- Proposal construction across both lengths: **4.094s**.
- Complete generation stage, including loading, hashes and saved metadata: **27.605s**. This includes the preceding two components.
- Exact scoring stage across saved chunks: **200.256s**, or **49.94 candidates/s**. This is separate from generation and validation.
- Independent generation validation: **8.801s**.
- Independent production validation: **26.817s**.
- Stored pilot files at report creation, excluding this README: **34,352,410 bytes (34.35 MB; 32.76 MiB)** across 53 files. The reused global index and prior caches are outside this directory.
- New survivor score cache: **2,588,672 bytes (2.59 MB; 2.47 MiB)**.

Scoring receipts record **10,000 fresh evaluations** and **0 cache reuses**. Prior cache files remained unchanged. Only the bounded 10,000-candidate proposal batch, its scores, compact feature model and evidence were saved; no full variant archive was generated. Timing components are not a prediction for a larger search.

## Independent validation

The [independent production audit](validation/production-independent.json) passed for the exact saved result. Its recorded scope is:

> All10000 saved scores reconcile with independent mask decoding, chunk identities and retained checksummed cache payloads. Only the explicitly listed subset is independently recomputed with a separate full-index distance scan. Candidate discovery is heuristic; this does not establish global optimality or a new upper bound.

The audit distinguishes structural reconciliation of the complete batch from independently recomputing selected scores. Do not describe sampled full-index rescoring as a second independent evaluation of all 10,000 guesses. The separate [generation audit](validation/generation-independent.json) records feature/candidate checks.

The production audit reconciled all 10,000 identities, masks, chunk intervals and retained checksummed cache payloads. It independently recomputed **51 distinct inputs** against the full index: the top 10, a fixed 40-candidate sample and the `maras` control, with overlaps deduplicated. The generation audit checked original-index bank counts, all 10,000 heuristic scores through a separate formula, exact-rational toy feature fixtures, and same-code deterministic proposal replay. It did not independently rebuild every production feature cell or use a second independent proposal algorithm.

The builder's [8-test receipt](validation/generation-tests.json) and the scorer's [4-test receipt](validation/scoring-controller-tests.json) preserve their additional fixture and failure/resume checks.

## Files and reproduction

- [generation.json](generation.json): proposal method, counts, timings and immutable input bindings.
- [feature-model.json](feature-model.json): reusable positional and same-answer co-occurrence features.
- [prior-evaluated-keys.json](prior-evaluated-keys.json): pinned novelty-exclusion keys.
- [candidates.jsonl](candidates.jsonl): the fixed 10,000 proposed guesses and their provenance.
- [scores.jsonl](scores.jsonl): every exact coverage count and 125-byte prompt mask, represented as hex, with prompt IDs.
- [result.json](result.json): rankings, baseline comparison and score-stage evidence.
- [score-plan.json](score-plan.json) and `score-chunks/`: resumable scoring inputs and 40 immutable 250-query receipts.
- `scores.sqlite`: separate bounded memoization cache; eviction would only cause later rescoring.

Run from the project root. Generation requires a fresh destination; the scorer can resume the identical saved batch. The builder reads the prior cache locations named in its source, so recreating byte-identical candidates requires those same pinned prior-cache snapshots.

```powershell
New-Item -ItemType Directory -Path outputs/global-search-max8/positional-candidates-no-xz-NEW/validation
Copy-Item -LiteralPath outputs/global-search-max8/positional-candidates-no-xz-001/validation/generation-tests.json,outputs/global-search-max8/positional-candidates-no-xz-001/validation/scoring-controller-tests.json -Destination outputs/global-search-max8/positional-candidates-no-xz-NEW/validation
python scripts/build_positional_candidate_pilot.py --output outputs/global-search-max8/positional-candidates-no-xz-NEW --seed 2026120201
python scripts/run_positional_candidate_pilot.py --output outputs/global-search-max8/positional-candidates-no-xz-NEW
python scripts/audit_positional_candidate_pilot.py --directory outputs/global-search-max8/positional-candidates-no-xz-NEW --phase generation --output outputs/global-search-max8/positional-candidates-no-xz-NEW/validation/generation-independent.json
python scripts/audit_positional_candidate_pilot.py --directory outputs/global-search-max8/positional-candidates-no-xz-NEW --phase production --output outputs/global-search-max8/positional-candidates-no-xz-NEW/validation/production-independent.json
python scripts/report_positional_candidate_pilot.py --output outputs/global-search-max8/positional-candidates-no-xz-NEW --audit outputs/global-search-max8/positional-candidates-no-xz-NEW/validation/production-independent.json
```

The copied test receipts concern unchanged implementation code; their hashes are rechecked. If code changes, rerun the corresponding test scripts and save new truthful test receipts instead of copying the old ones. Both data audits above run anew for the regenerated artifacts. The report command requires the independently passed production audit for that exact result; an older data-audit receipt cannot certify a regenerated batch automatically.

Key bindings:

- Source SHA256: `9ae71de46997b48b8c1617f91b6a73e6254cdd63624c0cd5924df9a4f8b92557`.
- Index identity: `3f8bd879194f6aea957956cf9c77e9d32aa50a54ff01468d37e63ac6d4e1b6fa`.
- Model: `global-deepcut-full-damerau-max8-v1`.
- Generation receipt SHA256: `331f9faaab59d649d54ccd43badc1ee9128abbfdb6e9af575777f21593852734`.
- Result SHA256: `3d4c40062e7db9bcae84c34e3f410bc676115b574b18bde6d54bdec7785352ca`.
- Independent production audit SHA256: `b082910e34a4e7184ae9441a95aad7a51c5f621ce3654853f74cb462dfb59af7`.
- Independent generation audit SHA256: `b7e4b0d2da1dc3ae32aa4df96096b748fedd51c8d489d1d7ef7d7690266bf2fc`.
- Report implementation SHA256: `de1155ce9b4efb2f4dbe1d0ae6a3a66a661543c42aafd8499d24d374a2c9ac4e`.

## Interpretation and next step

Keep `maras` as the best known single. The completed batch is evidence about this particular proposer and fixed candidate set, so a larger run of identical sampling has no demonstrated improvement guarantee. Any next iteration should be another explicitly bounded comparison of revised or more diverse proposals. No adaptive second batch was launched here.

All 993 archived prompts are the evaluation objective. This pilot makes no future-question performance claim, no full no-x/z-domain completeness claim and no global-optimality claim. It does not change the previously saved proof checkpoints or publish new GitHub files.
