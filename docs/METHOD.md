# Matching and optimization method

## Objective

Find one string, or a set of six strings, that can reach a Deep-cut answer in as many of the **993 archived prompt occurrences** as possible under the declared correction model. Every prompt occurrence has equal weight and is counted once, regardless of how many answers match. Prompt identity is `(mode, game_id, round)`; similar wording does not merge separate answer banks.

Only historical coverage determines the result. This project does not use statistical significance, holdout prediction, or expected game points as its optimization objective. The bundled analysis covers Deep cuts only. Rare and One in a Krillion belong to a separate, uncompleted combined-tier investigation.

## Exact matching model

1. Count the raw guess's Unicode codepoints before normalization. Inputs must contain 1–8 codepoints. Case, punctuation, spaces, and any terminal `s` count toward this limit.
2. Normalize the original guess once: strip outer whitespace, lowercase, remove one leading whole-word `the` followed by whitespace, remove all whitespace, and remove **one** final `s`. Normalize original answer strings in the same way when building the index. Do not normalize an already normalized target again: removing a terminal `s` is not idempotent.
3. Use an edit allowance of **0** for raw lengths 1–4, **1** for lengths 5–7, and **2** for length 8.
4. Compare the whole normalized guess with whole normalized targets using **unrestricted Damerau–Levenshtein distance**. Insertion, deletion, substitution, and adjacent transposition each cost one edit; mixtures are allowed. This is not the more restrictive optimal-string-alignment distance.
5. A prompt is covered if at least one indexed Deep-cut target for that prompt is within the allowance.

For example, both the answer `James` and the guess `jame` normalize to `jame`. The guess `tames` has five typed characters, normalizes to `tame`, and is one substitution from that normalized target. These are examples of the offline rule, not fresh live-game tests.

The index retains every normalized target length. Unicode lowercasing can expand a character, so the eight-character cap applies to typed input, not necessarily normalized length. No first-name aliases, first-word completions, or other undocumented aliases are invented.

## Two input profiles

**Compact** is the primary profile: raw guesses are lowercase and contain no whitespace. Its best-found single string is `maras` at **154/993**, and its best-found six-string set covers **357/993**.

**Ideal normalization** is a separate sensitivity profile. It permits case and ignored `the`/space padding under the assumption that those typed characters still increase the edit allowance. This behavior has not been verified as current live behavior. The cache preserves these rows separately; do not mix their larger coverage counts into the compact headline results. Likewise, a search limited to eight normalized characters does not prove completeness for raw uppercase Unicode inputs that expand during lowercasing.

## Compact storage

The binary index stores each distinct normalized target once, followed by its sparse prompt memberships. The coverage cache stores a **125-byte bit mask** for each evaluated input: bit `i` marks prompt ID `i`. It also records the raw input, profile, normalized core, allowance, matched-target count, timings, and model/source identity.

This preserves all information needed to compare evaluated inputs and compute their prompt unions. It does not store an exhaustive list of typo variants or every guess-to-answer link. Equal `(normalized core, allowance)` pairs can reuse the same coverage result. Hashes and model metadata prevent unrelated sources or matching rules from being silently mixed.

## Candidate discovery and sequence optimization

Discovery used repeated indexed targets, prior candidate seeds, local edit neighborhoods, and candidates selected by the sequence optimizer's prompt weights. Every accepted candidate was scored against all 993 prompt banks. These discovery rounds supply feasible candidates; they are not exhaustive proofs over all allowed strings.

For the saved candidate pool, identical global coverage masks were grouped. Strictly contained masks were removed with retained superset witnesses, which is safe for this equal-cost maximum-union objective. A joint mixed-integer optimization selected at most six masks. It did not simply take the six individually highest-scoring strings.

Round 007 contains **49,490 evaluated compact inputs**, **29,459 distinct masks**, and **15,542 retained nondominated masks**. HiGHS proved a six-string optimum of **357 prompts within that pool**. This establishes the pool's maximum coverage value, not a unique winning set or a maximum over every possible string.

All **720 permutations** of the chosen six-set were checked. Its saved order maximizes the sum of cumulative coverage for that set:

`marlings → salas → chippers → mares → colouros → campoons`

Cumulative coverage is **151, 221, 261, 297, 330, 357**. Ordering is conditional on this selected set; it is not a proof of the best joint set/order for every smaller guess budget.

## Validation and remaining limits

The original index audit reconciled every indexed target and membership with the hashed official-only source. Later independent validation rescored the selected results using a separate unrestricted-Damerau implementation. The Round 007 receipt checked **68 inputs**, including the selected strings, four new pricing candidates, and 50 sampled inputs from the latest discovery batch. It also checked the saved pool's grouping, every dominance witness, the union, ordering, and solver-bound consistency. The sampled score audit does not independently rescore all cache rows.

The underlying research separately closed compact normalized lengths 0–6 at an upper bound of 154. The length-7 and length-8 searches were stopped with resumable work remaining. The publication therefore calls **154 and 357 best found**, and does not claim a global optimum. This repository is a compact results-and-tooling publication, not a complete archive of every unfinished proof checkpoint.

Coverage measures a potential Deep-cut match. It does not simulate which suggestion the server chooses among competing matches, undisclosed aliases, or live acceptance. No fuzzy tie-break investigation is included. Actual non-Deep-cut literal collisions are recorded separately: notably, `mares` is a Rare literal answer on the archived Wordle prompt. That collision is separate from the mathematical Deep-cut coverage objective.
