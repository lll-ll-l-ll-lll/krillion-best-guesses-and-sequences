# Krillion: best guess and sequences

This repository attempts to predict the best single guess and sequences in order to find "deep-cut" answers through its "autocorrect" feature in the game Krillion (krillion.io). For example, if you guessed "jame", it would autocorrect to "James". Krillion has a number of rules that affect autocorrect that are factored into this. The goal was was to find the best sequence of guesses that would yield a deep-cut answer for ANY given prompt. 

Please note that the actual answer database files are not in this repository because they are too large. A link is at the bottom.

This repository contains the compact answer index, evaluated guesses, best-found results, validation evidence, and tools for scoring guesses and optimizing sequences. The objective is exact coverage of the available historical dataset: a prompt counts once when at least one Deep-cut answer can match. This is independent research, not an official Krillion project or a recovered implementation of its server.

## Current results

The December 1, 2026 snapshot contains **993 archived prompt occurrences**, **2,604,513 official Deep-cut answer rows**, and **2,212,709 distinct normalized targets**.

For lowercase guesses without spaces, limited to eight typed Unicode characters:

- **Best single found: `maras` — 154 / 993 prompts (15.5%).**
- **Best six-string sequence found: 357 / 993 prompts (36.0%).**

```text
marlings → salas → chippers → mares → colouros → campoons
   151       221       261      297       330        357
```

The numbers are cumulative prompt coverage. The sequence is selected for its combined coverage, so its first string need not be the best standalone string.

The six-string coverage value is **proved optimal within the 49,490 evaluated compact inputs**. A compact input is the label for a guess that:
- Is 1–8 typed characters long.
- Is lowercase.
- Contains no spaces or other whitespace.
It does not have to be a real word. For example, maras and blackcks both qualify.

It is not proved optimal over every possible input. All 720 orders of the selected six-set were checked. Both headline results are described as **best found**, not guaranteed global optima.

These are modeled opportunities to reach a Deep cut, not measured live-game acceptance rates.

## Search progress — December 2, 2026

The headline results remain **154/993 for one guess** and **357/993 for six**. The single-guess proof now places the optimum between **154 and 758**; normalized core lengths 0–6 cannot improve on 154, while lengths 7–8 remain unresolved. This does not establish near-optimality. The six-string proof still applies only to the original 49,490-input pool; the later candidates have not been included in a new sequence optimization.

Two further 10,000-input batches were scored against all 993 prompts. Positional letter/co-occurrence proposals reached `maranias` at **135**. A follow-up guided by previously scored parents reached `marianas` at **149**, a score already recorded in earlier research. “New” batch inputs means absent from the specified prior caches, not never evaluated anywhere in the project.

The follow-up used **seven persistent workers**: **35.298 seconds** for its scoring stages and **39.580 seconds** for the measured scoring session including worker startup and shutdown. These are workload-specific measurements. Recent proposals exclude `x` and `z`; **all answer targets remain in the scorer**. The two batches use a narrower 24-letter ASCII proposal alphabet.

See [search progress and limitations](docs/SEARCH-PROGRESS.md), the [latest batch evidence](results/search-progress/promising-parallel-no-xz-002/README.md), and [research code notes](research/README.md).

## Quick start

Use **Python 3.11 or later**. The normal workflow does not require Rust, Git LFS, or the old generated archive.

```sh
git clone https://github.com/lll-ll-l-ll-lll/krillion-best-guesses-and-sequences.git
cd krillion-best-guesses-and-sequences
python -m pip install -r requirements.txt
python krillion.py verify
python krillion.py summary
python krillion.py score --guess maras --guess james
```

Commands print JSON. `verify` checks the bundled file hashes, binary formats, model identity, and cache consistency. `score` reports each input's normalized form, edit allowance, matching-target count, covered prompt IDs, and the union of all supplied guesses.

Reproduce the saved sequence's coverage:

```sh
python krillion.py score --guess marlings --guess salas --guess chippers --guess mares --guess colouros --guess campoons
```

Inspect the normalized answers behind a guess:

```sh
python krillion.py score --guess maras --matches --limit 20
python krillion.py score --guess maras --qid 662 --limit 20
```

`--qid` restricts the displayed evidence to one archived prompt; the reported coverage count remains global. `--limit` limits displayed evidence only, never the scoring. Evidence uses normalized indexed targets, not original spellings or undisclosed aliases.

The shipped SQLite cache is opened read-only. Cached results are reused; uncached inputs and requested match evidence are calculated with RapidFuzz's unrestricted Damerau–Levenshtein implementation. Scoring does not change the historical cache or generate a variant archive.

## Correction rules used here

1. Count the typed input length before normalization, with a maximum of eight Unicode codepoints.
2. Lowercase; strip outer whitespace; remove a leading whole-word `the` followed by whitespace; remove all whitespace; remove **one** final `s`.
3. Allow zero edits for typed lengths 1–4, one for 5–7, and two for 8.
4. Match whole normalized answers using unrestricted Damerau–Levenshtein distance: insertions, deletions, substitutions, adjacent swaps, and allowed mixtures.

Normalize original answers once when constructing the index. Do not normalize an already normalized target a second time. No first-name or other hidden aliases are invented, and no popularity-inferred rarity labels are included.

The default `compact` profile requires lowercase inputs without whitespace. The separate `ideal_normalization` profile allows case and ignored padding:

```sh
python krillion.py score --profile ideal_normalization --guess "the  ala"
```

There are **two spaces** in that example. Padding's effect on the edit allowance is a conditional model assumption, not verified current game behavior. Its larger counts are kept separate from the headline compact results. See [the full method](docs/METHOD.md).

## What the files do

- **`krillion.py`** — portable entry point for verification, summaries, scoring, and answer evidence.
- **`data/index/targets.bin`** — every distinct normalized Deep-cut target, stored once.
- **`data/index/memberships.bin`** — the archived prompt IDs associated with each target.
- **`data/index/questions.json`** — the 993 prompt identities, wording, categories, and answer-bank counts.
- **`data/index/metadata.json` and `data/manifest.json`** — model definitions, source identity, sizes, and SHA-256 checksums.
- **`data/coverage-cache.sqlite`** — 54,232 evaluated inputs: 49,490 compact and 4,742 conditional-profile rows. Each stores a 125-byte prompt-coverage mask plus query metadata.
- **`results/best.json`** — concise headline results and their complete covered-prompt lists.
- **`results/pool-result.json` and `results/solver/`** — the final evaluated-pool result, selected sequence, solver status, and optimization log.
- **`results/pricing.json` and `results/pricing.weights.txt`** — weights used to guide further candidate discovery. Their bounds apply to the saved pool until an exhaustive search establishes otherwise.
- **`results/search-progress/`** — later single-guess proof receipts, bounded discovery batches, parallel-scoring measurements and their validation evidence.
- **`docs/SEARCH-PROGRESS.md`** — what the later work established, what remains unresolved, and how cache-scoped novelty differs from a first-ever discovery.
- **`research/`** — reference implementations and environment notes for the later research workflow; see [its README](research/README.md).
- **`validation/`** — saved source/index and independent score audits, plus literal-collision evidence. Publication-specific checks are included here too.
- **`scripts/optimize_global_candidate_pool.py`** — re-optimize sequences over the saved cache without generating new guesses.
- **`scripts/optimize_coverage_groups.py`, `order_optimized_sequence.py`, and `model.py`** — the solver, ordering, and model helpers used by that optimizer.
- **`native/global_deepcut_scorer.rs`** — the Rust scorer source used during the original research. It is retained for inspection; the portable CLI does not require its Windows executable.
- **`docs/` and `provenance/`** — methodology, pinned upstream sources, attribution notices, and original-versus-published artifact hashes.
- **`tests/`** — focused checks for the portable runtime and data contracts.

The core index and cache occupy about **62 MB**, uncompressed. There is no multi-gigabyte generated-guess archive in this repository. `.gitattributes` preserves file bytes so checksum-bound artifacts survive cloning unchanged.

## Re-run the candidate-pool optimization

```sh
python scripts/optimize_global_candidate_pool.py --output runs/reproduce-six --k 6 --time-limit 120 --incumbent results/pool-result.json
```

This groups identical global coverage masks, removes strict subsets with witnesses, jointly selects up to six strings, and orders the selected set. It writes a fresh result under `runs/`, which is ignored by Git, and leaves the supplied cache unchanged. Use a new output directory for each run.

The command accepts `--k` from 1 through 8 because ordering checks all `k!` permutations. A time limit can leave an unproved bound; inspect the saved solver status rather than assuming every run reaches an optimum. Candidate-pool optimality does not establish optimality over unsearched strings.

Run the portable tests with:

```sh
python -m unittest discover -s tests -v
```

## Data origin and excluded archive

The answer source is [Microhx/krillion-answers](https://github.com/Microhx/krillion-answers), pinned to commit [`a944f7ee7e3888d372d25c1eeb592d3b1eebf5ff`](https://github.com/Microhx/krillion-answers/tree/a944f7ee7e3888d372d25c1eeb592d3b1eebf5ff). Only rows explicitly marked `source == "official"` were retained. The pinned compressed source is about 22 MB; [SOURCES.md](docs/SOURCES.md) supplies its download link, hashes, filtering details, and verification receipt.

The older approximately 23 GB archive of generated guesses was produced locally from that source under a narrower model. It is excluded; it was not a separate upstream download. This compact publication includes the data needed to inspect and reproduce the current scoring and candidate-pool optimization.

Historical receipts have machine-local path prefixes replaced with `original-workspace/`. Those references describe the original research layout, not additional files promised in this repository. [The artifact provenance map](provenance/artifacts.json) distinguishes original hashes from the hashes of these publication copies.

Game content remains subject to the [preserved upstream data notice](provenance/upstream/DATA-NOTICE.md). The upstream [MIT license](provenance/upstream/LICENSE) applies to its tooling and documentation, not to the game content. The correction investigation also drew on [Parv Bhadra's article](https://parv.bearblog.dev/krillion/) and the [developer Q&A](https://www.reddit.com/r/Krillion/comments/1wefalx/krillion_dev_answers_your_questions/).
