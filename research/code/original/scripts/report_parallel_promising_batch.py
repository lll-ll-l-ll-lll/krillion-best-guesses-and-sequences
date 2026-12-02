"""Report the completed seven-worker follow-up from its passed audit receipts.

Only README.md is written. No candidates, scores, audits or checkpoints change.
"""
import argparse
import json
from pathlib import Path

from global_deepcut_cache import ROOT, read, sha

DEFAULT = ROOT / 'outputs/global-search-max8/promising-parallel-no-xz-002'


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


def bytes_text(number):
    return f'{number:,} bytes ({number / 1_000_000:.2f} MB; {number / 2**20:.2f} MiB)'


def report(directory=DEFAULT):
    directory = Path(directory).resolve()
    result_path = directory / 'result.json'; result = read(result_path)
    generation_path = checked(result['evidence']['generation']); generation = read(generation_path)
    audit_path = directory / 'validation/production-independent.json'; audit = read(audit_path)
    generation_audit_path = directory / 'validation/generation-independent.json'
    generation_audit = read(generation_audit_path)
    overlap_path = directory / 'validation/historical-overlap-note.json'
    historical_path = ROOT / 'outputs/global-search-max8/anchor-benchmark-001/result.json'
    if overlap_path.exists():
        overlap = read(overlap_path)
        require(sha(historical_path) in hashes_in(overlap) and sha(result_path) in hashes_in(overlap),
                'Historical overlap note does not bind these results')
        overlap_sentence = 'The [historical overlap note](validation/historical-overlap-note.json) binds this known example; it is not a census of all earlier evaluations.'
        overlap_binding = f'- Historical overlap note SHA256: `{sha(overlap_path)}`.\n'
    else:
        overlap_sentence = 'The report checks this known earlier witness directly; this is not a census of all earlier evaluations.'
        overlap_binding = ''
    previous = read(historical_path)['controls'][1]
    require((previous['raw'], previous['core'], previous['budget'], previous['coverage_count']) ==
            ('marianas', 'mariana', 2, 149), 'Historical overlap witness differs')
    require(result['status'] == 'scoring_complete' and result['candidate_count'] == 10000,
            'A completed 10,000-input scoring result is required')
    require(audit['status'] == generation_audit['status'] == 'passed', 'Both independent audits must pass')
    require(sha(result_path) in hashes_in(audit), 'Production audit does not bind this result')
    require(sha(generation_path) in hashes_in(generation_audit), 'Generation audit does not bind this generation')
    require(result['workers'] == 7 and result['prompt_count'] == 993, 'Worker/domain configuration differs')
    require(not result['whole_domain_optimality_proven'] and result['prior_caches_unchanged'], 'Unexpected result scope')
    require(generation['config']['selected_per_length'] == {'7': 8000, '8': 2000}, 'Candidate quota differs')
    for field in ('source_sha256', 'index_identity', 'model_version'):
        require(result[field] == generation[field], 'Generation/result identity differs')
    for key in ('candidates', 'scores', 'score_plan'):
        checked(result['evidence'][key])
    for references in ('chunks', 'runs'):
        for reference in result['evidence'][references]:
            checked(reference)
    for reference in generation['bindings'].values():
        checked(reference)
    for reference in generation['sourcebindings'].values():
        checked(reference)
    for reference in generation['prior_cache_bindings']:
        checked(reference)
    tests = []
    for name in ('generation-tests.json', 'controller-tests.json'):
        receipt = read(directory / 'validation' / name)
        require(receipt['status'] == 'passed', 'A focused test receipt has not passed')
        for key, value in receipt['bindings'].items():
            if isinstance(value, dict):
                checked(value)
            else:
                require(sha(ROOT / key) == value, 'Test implementation changed')
        tests.append((name, receipt.get('tests_run', receipt.get('test_count'))))
    pool_tests = read(directory / 'validation/pool-tests.json')
    require(pool_tests['status'] == 'passed', 'Worker lifecycle tests have not passed')
    for reference in pool_tests['bindings'].values():
        checked(reference)
    chunks = [read(r['path']) for r in result['evidence']['chunks']]
    require(len(chunks) == 23 and [c['end'] - c['start'] for c in chunks] == [448] * 22 + [144],
            'Checkpoint layout differs')
    runs = [read(r['path']) for r in result['evidence']['runs']]
    require(len(runs) == 1, 'This report describes the recorded single production session')
    run = runs[0]; pool = run['pool_stats']; shutdown = run['pool_shutdown_stats']
    require(run['workers'] == 7 and run['new_chunks'] == 23 and run['completed_candidates'] == 10000,
            'Production session scope differs')
    require(pool['successful_call_count'] == 23 and pool['failed_call_count'] == 0,
            'Unexpected worker call status')
    require(shutdown['closed'] and not shutdown['broken'], 'Worker pool did not close cleanly')
    workers = shutdown['worker_stats']
    require(len(workers) == 7 and sum(w['query_count'] for w in workers) == 10000, 'Worker accounting differs')
    require(all(w['cleanup']['python_exited'] and w['cleanup']['native_exited'] for w in workers),
            'A worker remained alive after the run')
    require(audit['candidate_count'] == 10000, 'Audit did not reconcile the complete candidate batch')
    require(len(audit['production_workers_covered']) == 7, 'Independent score sample omitted a worker')
    best = result['batch_best']; baseline = result['baseline']; winner = result['best_known']
    require(baseline['raw'] == 'maras' and baseline['coverage_count'] == 154, 'Baseline differs')
    improved = best['coverage_count'] > 154
    finding = (f"This batch improved the best known single guess: **`{best['raw']}` covers {best['coverage_count']}/993 prompts**, "
               f"{best['coverage_count'] - 154} more than `maras` at 154."
               if improved else
               f"This batch did **not** improve `maras` at 154/993. Its best guess was **`{best['raw']}` at {best['coverage_count']}/993**.")
    top_lines = '\n'.join(f"- `{r['raw']}`: **{r['coverage_count']}/993**." for r in result['top_20'][:10])
    subgroup_lines = '\n'.join(
        f"- Core length {r['core_length']}: `{r['best']['raw']}` at **{r['best']['coverage_count']}/993**; "
        f"{r['candidate_count']:,} batch inputs, {r['at_least_100']:,} reached at least 100 prompts."
        for r in result['per_core_length'])
    worker_lines = '\n'.join(
        f"- Worker {w['worker_id']}: Python PID {w['python_pid']}, native PID {w['native_pid']}; "
        f"**{w['query_count']:,} queries**; both processes exited."
        for w in workers)
    test_labels = {'generation-tests.json': 'builder tests', 'controller-tests.json': 'controller tests'}
    tests_lines = ', '.join(f"[{count} {test_labels[name]}](validation/{name})" for name, count in tests)
    files = [p for p in directory.rglob('*') if p.is_file() and p.name != 'README.md']
    size = sum(p.stat().st_size for p in files)
    proposal_seconds = sum(d['elapsed_seconds'] for d in generation['domains'])
    method_labels = {'adjacent_swap': 'adjacent swaps', 'one_substitution': 'single substitutions',
                     'two_substitutions': 'two-substitution proposals',
                     'cross_length_insertion': 'cross-length insertions',
                     'cross_length_deletion': 'cross-length deletions',
                     'fresh_conditional_fallback': 'fresh conditional proposals'}
    method_lines = '\n'.join(
        f"- Core length {d['core_length']}: " + ', '.join(f"{n:,} {method_labels[method]}" for method, n in d['selected_method_counts'].items())
        + f"; {d['distinct_selected_parent_ids']} producing parents and {d['distinct_selected_two_letter_prefixes']} two-letter prefixes."
        for d in generation['domains'])
    text = f"""# Coverage-guided candidates with seven persistent workers

{finding} Every score uses all **993 historical prompt occurrences** and the immutable full Deep-cut index. This is a bounded discovery batch, not a proof that the best string has been found.

## Candidate construction

The builder used actual cached historical coverage to choose **{generation['selected_parent_count']} parent strings** from three unchanged earlier caches. It selected 192 seven-character parents and 96 eight-character parents, ranked by coverage with two-letter-prefix diversity caps. It excluded all **{generation['prior_budget2_keys']:,} previously evaluated `(normalized core, budget=2)` keys**, regardless of the saved query profile.

Novelty is limited to those three pinned cache snapshots, not every historical results-only receipt in the project. In particular, `marianas` at 149 had already appeared in the [earlier anchor benchmark](../anchor-benchmark-001/result.json), at `controls[1]`, outside those caches. {overlap_sentence} Its score here is a repeat finding, not a newly discovered global result.

Parent coverage ranks proposals first. The earlier prompt-balanced positional, same-answer bigram/trigram and soft consonant/vowel model is reused unchanged as a secondary ranking heuristic; its features were not rebuilt. Single substitutions, adjacent swaps, cross-length insertions/deletions and seeded two-position substitutions produce bounded in-memory pools. Each saved candidate retains its exact mutation trace and strongest observed producing parent within those pools. Seed: **{generation['seed']}**.

The selected batch contains **8,000 seven-character cores plus terminal `s`** and **2,000 eight-character cores not ending in `s`**. These are all eight typed characters and therefore receive two edits. The final proposal alphabet is the 24 lowercase ASCII letters excluding `x` and `z`; this is narrower than the full compact no-x/z domain. All original answer targets and their characters remain in the scorer, including `x`, `z`, punctuation and non-ASCII characters.

Selected mutation families:

{method_lines}

All 2,000 eight-character candidates are insertions into stronger seven-character parents because the declared coverage-first ranking selected them. No conditional fallback was needed. The eight-character subset is therefore not a balanced comparison of mutation families.

The scoring model remains unchanged: lowercase, remove a leading whole-word The and whitespace, then remove one terminal `s`, once on each side. Unit-cost unrestricted Damerau distance allows insertion, deletion, substitution and adjacent swaps, including mixed edits. Raw lengths 1–4 / 5–7 / 8 receive 0 / 1 / 2 edits. Coverage counts a prompt once when any official Deep-cut target matches; it does not model which suggestion the live server would choose.

## Results

Top batch inputs, ordered by exact coverage and then raw spelling:

{top_lines}

Per-length results:

{subgroup_lines}

There are **{result['above_incumbent']:,} batch guesses above 154**. Best known after this batch: **`{winner['raw']}` at {winner['coverage_count']}/993**. No sequence optimization or live-game tests were performed. The historical dataset is the entire objective; no future-question performance claim is made.

## Persistent scoring and checkpoints

Seven worker processes each loaded one native scorer and stayed alive across the batch. The coordinating process only validated, deduplicated, checkpointed and wrote the cache; it did not start an eighth native scorer. Work was assigned in tasks of 32 queries. There are **23 committed checkpoints: 22 of 448 inputs and a final 144**. A checkpoint advances only after every score has been validated and committed.

The receipts contain **{result['fresh_scores_in_receipts']:,} fresh scores** and **{result['cache_reuses_in_receipts']:,} cache reuses**. All 23 pool calls completed without a failed call. Recorded production identities and final query accounting:

{worker_lines}

The final run receipt confirms clean shutdown of all seven Python/native worker pairs. Source, index, model, scorer, generator, candidates, prior caches and implementation hashes are pinned in the generation and scoring plans. Prior files were checked unchanged after the run. New scores live in a separate cache with a 50 MiB main-file limit; the fixed 10,000-input evidence is also retained in JSON receipts.

## Measured time and storage

- Complete generation stage, including cache/input validation and saved metadata: **{generation['elapsed_seconds']:.3f} seconds**.
- Proposal pool construction within that generation stage: **{proposal_seconds:.3f} seconds**.
- Persistent pool startup: **{pool['startup_seconds']:.3f} seconds**.
- Time inside pool scoring calls: **{pool['scoring_seconds']:.3f} seconds**.
- Sum of checkpoint scoring stages, including central validation/cache work: **{result['score_stage_seconds']:.3f} seconds**, **{result['score_rows_per_second']:.2f} inputs/second**. This excludes pool startup/shutdown and checkpoint-file writing.
- Measured scoring session including pool lifecycle, cache work and checkpoints: **{result['session_elapsed_seconds_including_pool_lifecycle']:.3f} seconds**. This excludes preflight input checks, generation and independent audits.
- Independent generation audit: **{generation_audit['elapsed_seconds']:.3f} seconds**; independent production audit: **{audit['elapsed_seconds']:.3f} seconds**.
- Saved batch files excluding this README: **{bytes_text(size)}** across {len(files)} files. Reused indexes, prior caches and the prior feature model are outside this directory.
- New score cache: **{bytes_text((directory / 'scores.sqlite').stat().st_size)}**.

These timing components overlap where stated and should not all be added together. This batch differs from the earlier positional batch, so their elapsed times do not establish a controlled speedup ratio. The separate [fixed-input parallel benchmark](../parallel-scoring-benchmark-001/README.md) supplies the controlled comparison. No exhaustive variant archive was saved, and these measurements do not predict complete-search runtime.

## Independent validation

Both [generation](validation/generation-independent.json) and [production](validation/production-independent.json) audits passed for the exact saved artifacts. The generation audit's recorded scope is:

> {generation_audit['scope']}

All 10,000 saved candidate/score identities and masks were reconciled with their checkpoint and cache records. The audit independently rescored **{audit['independent_full_index_rescore_count']} distinct inputs** against the full original index, including the baseline, top ten and fixed sampled candidates, covering **all seven production workers**. This is not a second full independent evaluation of every candidate. Additional focused evidence: {tests_lines}, plus [worker lifecycle tests](validation/pool-tests.json). The full seven-test worker-pool suite was rerun successfully against the final frozen implementation.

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
python scripts/build_promising_followup.py --output outputs/global-search-max8/promising-parallel-no-xz-NEW --seed {generation['seed']}
python scripts/audit_parallel_promising_inputs.py --directory outputs/global-search-max8/promising-parallel-no-xz-NEW --output outputs/global-search-max8/promising-parallel-no-xz-NEW/validation/generation-independent.json
python scripts/run_parallel_promising_batch.py --output outputs/global-search-max8/promising-parallel-no-xz-NEW --workers 7
python scripts/audit_parallel_promising_batch.py --directory outputs/global-search-max8/promising-parallel-no-xz-NEW --output outputs/global-search-max8/promising-parallel-no-xz-NEW/validation/production-independent.json
python scripts/report_parallel_promising_batch.py --directory outputs/global-search-max8/promising-parallel-no-xz-NEW
```

The copied focused test receipts certify only their unchanged code bindings; rerun tests and record fresh receipts if the code changes. Both independent data audits run anew for the reproduced files. Old data-audit receipts cannot certify regenerated output automatically.

Key identities:

- Source SHA256: `{result['source_sha256']}`.
- Index identity: `{result['index_identity']}`.
- Model: `{result['model_version']}`.
- Generation receipt SHA256: `{sha(generation_path)}`.
- Result SHA256: `{sha(result_path)}`.
- Production audit SHA256: `{sha(audit_path)}`.
- Generation audit SHA256: `{sha(generation_audit_path)}`.
{overlap_binding}- Earlier overlap-witness result SHA256: `{sha(historical_path)}`.
- Report implementation SHA256: `{sha(__file__)}`.

This result applies to the saved candidate batch. It neither exhausts the no-x/z domain nor proves global optimality. Before another discovery batch, the prior-key exclusions could also incorporate earlier results-only scored inputs to avoid repeats such as `marianas`. The previous proof checkpoints remain unchanged; no new GitHub publication was made. No further batch was launched here.
"""
    path = directory / 'README.md'; path.write_text(text, encoding='utf-8')
    return {'path': str(path), 'sha256': sha(path), 'batch_best': best['raw'],
            'coverage': best['coverage_count'], 'improved_on154': improved}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, default=DEFAULT)
    args = parser.parse_args()
    print(json.dumps(report(args.directory)))
