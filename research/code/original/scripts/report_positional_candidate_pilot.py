"""Write the positional pilot README from completed, audited saved evidence.

This reporter generates no candidates, scores or validation results. Its only
output is the requested README.md in the completed pilot directory.
"""
import argparse
import json
from pathlib import Path

from global_deepcut_cache import ROOT, read, sha

DEFAULT = ROOT / 'outputs/global-search-max8/positional-candidates-no-xz-001'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def checked(reference):
    path = Path(reference['path'])
    require(sha(path) == reference['sha256'], 'Bound file changed: ' + str(path))
    return path


def hashes_in(value):
    if isinstance(value, dict):
        return set().union(*(hashes_in(v) for v in value.values()))
    if isinstance(value, list):
        return set().union(*(hashes_in(v) for v in value))
    return {value} if isinstance(value, str) and len(value) == 64 else set()


def format_bytes(value):
    return f'{value:,} bytes ({value / 1_000_000:.2f} MB; {value / 2**20:.2f} MiB)'


def report(output, audit_path=None):
    output = Path(output).resolve()
    result_path = output / 'result.json'; result = read(result_path)
    generation_path = checked(result['evidence']['generation']); generation = read(generation_path)
    audit_path = Path(audit_path or output / 'validation/production-independent.json').resolve()
    audit = read(audit_path)
    generation_audit_path = output / 'validation/generation-independent.json'
    generation_audit = read(generation_audit_path)
    generator_tests = read(output / 'validation/generation-tests.json')
    scorer_tests = read(output / 'validation/scoring-controller-tests.json')
    require(result['status'] == 'scoring_complete' and result['candidate_count'] == 10000,
            'The complete10,000-candidate scoring result is required')
    require(audit['status'] == 'passed', 'Independent production audit has not passed')
    require(generation_audit['status'] == 'passed' and generation_audit['generation_sha256'] == sha(generation_path),
            'Independent generation audit does not bind this generation')
    require(generator_tests['status'] == scorer_tests['status'] == 'passed', 'Fixture/controller tests have not passed')
    checked(generator_tests['implementation']); checked(generator_tests['test_source'])
    for name, digest in scorer_tests['bindings'].items():
        require(sha(ROOT / name) == digest, 'Scoring fixture binding changed')
    require(sha(result_path) in hashes_in(audit), 'Independent audit does not bind this exact result')
    for field in ('source_sha256', 'index_identity', 'model_version'):
        require(result[field] == generation[field], 'Generation/result identity differs: ' + field)
    for key in ('score_plan', 'candidates', 'scores'):
        checked(result['evidence'][key])
    for ref in result['evidence']['chunks']:
        checked(ref)
    for ref in generation['bindings'].values():
        checked(ref)
    require(generation['candidate_count'] == 10000 and generation['config']['proposal_alphabet_size'] == 24,
            'Proposal batch or alphabet differs from the approved pilot')
    require(generation['config']['selected_per_length'] == 5000 and not result['whole_domain_optimality_proven'],
            'Unexpected candidate quota or optimality claim')
    require(result['prompt_count'] == 993 and result['baseline']['coverage_count'] == 154, 'Baseline/domain mismatch')
    ranking = result['top_20']
    require(ranking and all(a['coverage_count'] >= b['coverage_count'] for a, b in zip(ranking, ranking[1:])),
            'Ranking is not ordered by coverage')
    best = result['batch_best']; baseline = result['baseline']; improved = best['coverage_count'] > baseline['coverage_count']
    result_sentence = (
        f"The positional-frequency proposal batch found an improvement: **`{best['raw']}` covers {best['coverage_count']}/993 prompts**, "
        f"{best['coverage_count'] - baseline['coverage_count']} more than the previous `maras` baseline of 154."
        if improved else
        f"The first positional-frequency batch did **not** improve the existing `maras` baseline of 154/993. "
        f"Its best new guess was **`{best['raw']}` at {best['coverage_count']}/993**. "
        "This outcome does not establish that another frequency-based batch could not help.")
    feature_seconds = generation['feature_build_seconds']
    proposal_seconds = sum(d['elapsed_seconds'] for d in generation['domains'])
    build_seconds = generation['elapsed_seconds']
    scoring_seconds = result['score_stage_seconds']
    files = [p for p in output.rglob('*') if p.is_file() and p.name != 'README.md']
    stored_bytes = sum(p.stat().st_size for p in files)
    scorer_cache = output / 'scores.sqlite'
    top_lines = '\n'.join(f"- `{r['raw']}`: **{r['coverage_count']}/993**." for r in ranking[:10])
    length_lines = '\n'.join(
        f"- Core length {d['core_length']}: `{d['best']['raw']}`, **{d['best']['coverage_count']}/993**; "
        f"{d['candidate_count']:,} candidates, {d['at_least_100']:,} reached at least 100 prompts, "
        f"{d['above_incumbent']:,} exceeded 154."
        for d in result['per_core_length'])
    audit_scope = audit.get('scope')
    require(isinstance(audit_scope, str) and audit_scope.strip(), 'Audit receipt must state its actual validation scope')
    # The final audit owns the number and selection of independently rescored
    # inputs. Preserve its wording instead of guessing a sample size here.
    audit_seconds = audit.get('elapsed_seconds')
    require(type(audit['independent_full_index_rescore_count']) is int, 'Independent rescore count missing')
    rescore_count = audit['independent_full_index_rescore_count']
    audit_timing = (f"- Independent production validation: **{audit_seconds:.3f}s**."
                    if isinstance(audit_seconds, (float, int)) else
                    '- Independent production-validation timing is recorded in its audit receipt.')
    next_step = (
        "Use the improved incumbent when evaluating later proposals or certified pruning. A subsequent bounded "
        "batch could examine nearby strings while retaining diverse alternatives; no second batch was launched here."
        if improved else
        "Keep `maras` as the best known single. The completed batch is evidence about this particular proposer and "
        "fixed candidate set, so a larger run of identical sampling has no demonstrated improvement guarantee. "
        "Any next iteration should be another explicitly bounded comparison of revised or more diverse proposals. "
        "No adaptive second batch was launched here.")
    contents = f"""# Positional-frequency candidate pilot

{result_sentence}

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

Conditioned beam proposals and seeded weighted sampling provide several routes into the candidate pool. Two-letter-prefix caps preserve some diversity before selecting 5,000 candidates per length. Exact weights, smoothing, sampling temperatures, limits, prior-key exclusions and source hashes are in [generation.json](generation.json) and [feature-model.json](feature-model.json). The seed was **{generation['seed']}**.

## Results

Best new candidates, ordered by coverage and then raw spelling for reporting ties:

{top_lines}

Per-length results:

{length_lines}

The batch contains **{result['above_incumbent']:,} guesses above 154**. Best known after this pilot: **`{result['best_known']['raw']}`, {result['best_known']['coverage_count']}/993**. These are potential historical Deep-cut matches under the chosen model; they are not measured server-selection probabilities. No sequence optimization was performed.

## Timing and storage

- Feature construction: **{feature_seconds:.3f}s**.
- Proposal construction across both lengths: **{proposal_seconds:.3f}s**.
- Complete generation stage, including loading, hashes and saved metadata: **{build_seconds:.3f}s**. This includes the preceding two components.
- Exact scoring stage across saved chunks: **{scoring_seconds:.3f}s**, or **{result['score_rows_per_second']:.2f} candidates/s**. This is separate from generation and validation.
- Independent generation validation: **{generation_audit['elapsed_seconds']:.3f}s**.
{audit_timing}
- Stored pilot files at report creation, excluding this README: **{format_bytes(stored_bytes)}** across {len(files)} files. The reused global index and prior caches are outside this directory.
- New survivor score cache: **{format_bytes(scorer_cache.stat().st_size)}**.

Scoring receipts record **{result['fresh_scores_in_receipts']:,} fresh evaluations** and **{result['cache_reuses_in_receipts']:,} cache reuses**. Prior cache files remained unchanged. Only the bounded 10,000-candidate proposal batch, its scores, compact feature model and evidence were saved; no full variant archive was generated. Timing components are not a prediction for a larger search.

## Independent validation

The [independent production audit](validation/production-independent.json) passed for the exact saved result. Its recorded scope is:

> {audit_scope}

The audit distinguishes structural reconciliation of the complete batch from independently recomputing selected scores. Do not describe sampled full-index rescoring as a second independent evaluation of all 10,000 guesses. The separate [generation audit](validation/generation-independent.json) records feature/candidate checks.

The production audit reconciled all 10,000 identities, masks, chunk intervals and retained checksummed cache payloads. It independently recomputed **{rescore_count} distinct inputs** against the full index: the top 10, a fixed 40-candidate sample and the `maras` control, with overlaps deduplicated. The generation audit checked original-index bank counts, all 10,000 heuristic scores through a separate formula, exact-rational toy feature fixtures, and same-code deterministic proposal replay. It did not independently rebuild every production feature cell or use a second independent proposal algorithm.

The builder's [{generator_tests['tests_run']}-test receipt](validation/generation-tests.json) and the scorer's [{scorer_tests['tests_run']}-test receipt](validation/scoring-controller-tests.json) preserve their additional fixture and failure/resume checks.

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
python scripts/build_positional_candidate_pilot.py --output outputs/global-search-max8/positional-candidates-no-xz-NEW --seed {generation['seed']}
python scripts/run_positional_candidate_pilot.py --output outputs/global-search-max8/positional-candidates-no-xz-NEW
python scripts/audit_positional_candidate_pilot.py --directory outputs/global-search-max8/positional-candidates-no-xz-NEW --phase generation --output outputs/global-search-max8/positional-candidates-no-xz-NEW/validation/generation-independent.json
python scripts/audit_positional_candidate_pilot.py --directory outputs/global-search-max8/positional-candidates-no-xz-NEW --phase production --output outputs/global-search-max8/positional-candidates-no-xz-NEW/validation/production-independent.json
python scripts/report_positional_candidate_pilot.py --output outputs/global-search-max8/positional-candidates-no-xz-NEW --audit outputs/global-search-max8/positional-candidates-no-xz-NEW/validation/production-independent.json
```

The copied test receipts concern unchanged implementation code; their hashes are rechecked. If code changes, rerun the corresponding test scripts and save new truthful test receipts instead of copying the old ones. Both data audits above run anew for the regenerated artifacts. The report command requires the independently passed production audit for that exact result; an older data-audit receipt cannot certify a regenerated batch automatically.

Key bindings:

- Source SHA256: `{result['source_sha256']}`.
- Index identity: `{result['index_identity']}`.
- Model: `{result['model_version']}`.
- Generation receipt SHA256: `{sha(generation_path)}`.
- Result SHA256: `{sha(result_path)}`.
- Independent production audit SHA256: `{sha(audit_path)}`.
- Independent generation audit SHA256: `{sha(generation_audit_path)}`.
- Report implementation SHA256: `{sha(__file__)}`.

## Interpretation and next step

{next_step}

All 993 archived prompts are the evaluation objective. This pilot makes no future-question performance claim, no full no-x/z-domain completeness claim and no global-optimality claim. It does not change the previously saved proof checkpoints or publish new GitHub files.
"""
    path = output / 'README.md'
    path.write_text(contents, encoding='utf-8')
    return {'path': str(path), 'sha256': sha(path), 'best_batch': best['raw'],
            'best_batch_coverage': best['coverage_count'], 'improved_on154': improved}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=DEFAULT)
    parser.add_argument('--audit', type=Path)
    args = parser.parse_args()
    print(json.dumps(report(args.output, args.audit)))
