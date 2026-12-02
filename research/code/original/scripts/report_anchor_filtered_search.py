"""Derive a compact report from a stable, independently audited anchor pilot.

Reads plans, checkpoints, caches and receipts; writes only result.json/README.md.
The benchmark and triangle census are separate evidence, never merged into the
search cursor state. Count-only completion is never scored-search completion.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import sqlite3

import rapidfuzz
from rapidfuzz.distance import DamerauLevenshtein
from global_deepcut_cache import ROOT, read, save, sha, utc

DEFAULT = ROOT / 'outputs/global-search-max8/anchor-filtered-no-xz-001'


def ref(path):
    path = Path(path).resolve()
    return {'path': str(path), 'sha256': sha(path)}


def checked(item):
    path = Path(item['path'])
    assert sha(path) == item['sha256'], f'Changed evidence: {path}'
    return path


def disjoint_packing(cases):
    """A greedy packing supplies a lower bound, not the largest such packing."""
    selected = []
    pairs = []
    for length in (7, 8):
        local = []
        ordered = sorted((c for c in cases if c['core_length'] == length),
                         key=lambda c: (-c['survivor_count'], c['case_id']))
        for case in ordered:
            distances = [(other, DamerauLevenshtein.distance(case['target'], other['target']))
                         for other in local]
            if any(distance <= 4 for _, distance in distances):
                continue
            for other, distance in distances:
                pairs.append({'case_a': other['case_id'], 'case_b': case['case_id'],
                              'core_length': length, 'anchor_distance': distance})
            local.append(case)
        selected.extend(local)
    return {
        'method': 'Per core length, descending complete survivor count then case_id; '
                  'retain an anchor only if its unrestricted Damerau distance from every retained anchor exceeds four.',
        'selected_cases': [{'case_id': c['case_id'], 'core_length': c['core_length'],
                            'target': c['target'], 'survivor_count': c['survivor_count']} for c in selected],
        'pairwise_distance_checks': pairs,
        'distinct_surviving_core_lower_bound': sum(c['survivor_count'] for c in selected),
        'proof': 'Radius-two balls around anchors more than four edits apart are disjoint by the triangle inequality. '
                 'Filtering preserves disjointness. Cores of lengths seven and eight are distinct; their canonical raw '
                 'representatives also differ. Summing complete counts in this packing therefore lower-bounds unique '
                 'surviving guesses in the stated benchmark cohort.',
        'limitations': 'Greedy packing need not maximize this lower bound. It is not a coverage-score bound, '
                       'a whole-catalog workload estimate, or a runtime projection.',
    }


def report(folder, audit_path):
    folder = Path(folder).resolve()
    state_path = folder / 'state.json'
    initial_state_bytes = state_path.read_bytes()
    state = json.loads(initial_state_bytes)
    plan_path = folder / 'plan.json'
    plan = read(plan_path)
    assert state['plan_sha256'] == sha(plan_path)
    assert plan['profile'] == 'compact_without_x_or_z'
    assert not state['whole_domain_complete']
    assert state['best']['coverage_count'] >= 154 and not set(state['best']['raw']).intersection('xz')
    inputs = read(checked(plan['inputs']))
    assert sum(d['anchor_target_count'] for d in inputs['domains']) == plan['full_catalog_anchor_count']
    for key in ('native', 'native_audit', 'controller', 'cache_implementation', 'scorer',
                'baseline_snapshot', 'short_length_certificate', 'input_audit'):
        checked(plan[key])
    native_audit = read(Path(plan['native_audit']['path']))
    assert native_audit['status'] == 'passed'
    audit_path = Path(audit_path).resolve()
    audit = read(audit_path)
    assert audit['status'] == 'passed'
    assert checked(audit['plan']) == plan_path
    assert audit['state_sha256'] == sha(state_path)
    assert checked(audit['state_snapshot']).read_bytes() == initial_state_bytes
    assert audit['source_sha256'] == plan['source_sha256'] and audit['index_identity'] == plan['index_identity']

    count_summary_path = folder / 'counts-summary.json'
    count_summary = read(count_summary_path)
    assert checked(count_summary['plan']) == plan_path
    counts = [read(checked(item)) for item in count_summary['receipts']]
    case_ids = {c['case_id'] for c in plan['benchmark_cases']}
    assert len(counts) == len(case_ids) == 20
    assert {c['case']['case_id'] for c in counts} == case_ids
    assert all(c['plan_sha256'] == sha(plan_path) and c['native']['count_only']
               and c['native']['complete'] and c['native']['survivors'] == [] for c in counts)
    chunks = [read(checked(item)) for item in state['receipts']]
    assert all(not r['count_only'] and r['scored_survivors'] == r['native_summary']['survivor_count'] for r in chunks)
    cache_kinds = Counter()
    for r in chunks:
        cache_kinds.update(r['score_cache_kinds'])
    visits = sum(r['scored_survivors'] for r in chunks)
    assert visits == sum(cache_kinds.values())
    assert audit['replayed_chunks'] == len(chunks) and audit['score_rows_reconstructed'] == visits
    runs = [(p, read(p)) for p in sorted((folder / 'runs').glob('*.json'))]
    assert sum(r['new_chunks'] for _, r in runs) == len(chunks)
    assert runs[-1][1]['state']['sha256'] == sha(state_path)
    last_cache = runs[-1][1]['cache_stats']
    cache_path = folder / 'scores.sqlite'
    with sqlite3.connect(f'file:{cache_path.as_posix()}?mode=ro', uri=True) as db:
        retained_rows, = db.execute('SELECT COUNT(*) FROM scores').fetchone()
    assert retained_rows == last_cache['retained_rows']
    assert cache_path.stat().st_size == last_cache['main_file_bytes'] <= plan['cache_main_file_limit_bytes']
    assert checked(audit['survivor_cache']) == cache_path

    triangle_path = folder / 'triangle-bounds.json'
    triangle = read(triangle_path)
    assert checked(triangle['plan']) == plan_path
    assert checked(audit['triangle_receipt']) == triangle_path
    tri_cases = {c['case_id']: c for c in triangle['cases']}
    assert set(tri_cases) == case_ids
    cases = []
    for count in counts:
        case = count['case']; native = count['native']; t = tri_cases[case['case_id']]
        progress = state['anchors'].get(case['case_id'], {'cursor': 0, 'complete': False})
        assert t['closes_against_improvement_on154'] == (t['whole_anchor_ball_coverage_upper_bound'] <= 154)
        cases.append({**case, 'survivor_count': native['survivor_count'],
                      'count_generation_complete': native['complete'],
                      'count_generation_seconds': native['generation_seconds'],
                      'whole_ball_upper_bound': t['whole_anchor_ball_coverage_upper_bound'],
                      'triangle_closes_against_154': t['closes_against_improvement_on154'],
                      'scored_cursor': progress['cursor'], 'controller_anchor_complete': progress['complete']})
    closed = [c for c in cases if c['triangle_closes_against_154']]
    open_cases = [c for c in cases if not c['triangle_closes_against_154']]
    assert len(closed) == triangle['closed_anchor_count']
    packings = {'all_twenty_anchors': disjoint_packing(cases),
                'triangle_unclosed_anchors_only': disjoint_packing(open_cases),
                'distance_implementation': {'package': 'rapidfuzz', 'version': rapidfuzz.__version__,
                    'function': 'distance.DamerauLevenshtein.distance'}}
    prior_path = ROOT / 'outputs/global-search-max8/single-proof-2026-12-02/result.json'
    prior = read(prior_path)
    assert prior['source_sha256'] == plan['source_sha256'] and prior['index_identity'] == plan['index_identity']
    assert prior['certified_global_upper_bound'] == 758
    scoring_seconds = sum(r['scoring_seconds'] for r in chunks)
    run_seconds = sum(r['elapsed_seconds'] for _, r in runs)
    result = {
        'format': 'anchor-filtered-no-xz-report-v1', 'created_utc': utc(),
        'status': 'audited_bounded_pilot_complete_whole_optimization_unresolved',
        'source_sha256': plan['source_sha256'], 'index_identity': plan['index_identity'],
        'model_version': plan['model_version'], 'profile': plan['profile'],
        'objective': plan['objective'], 'prompt_count': 993, 'raw_character_cap': 8,
        'excluded_final_characters': 'xz', 'answers_and_intermediate_edit_paths_keep_xz': True,
        'best_verified_single': {'raw': state['best']['raw'], 'coverage': state['best']['coverage_count'], 'denominator': 993},
        'whole_domain_complete': False, 'whole_domain_optimality_proven': False,
        'new_global_upper_bound': None,
        'inherited_upper_bound': {'value': 758, 'evidence': ref(prior_path),
            'scope': 'Earlier bound for the larger unrestricted compact universe remains valid for this subset; this pilot did not tighten it.'},
        'catalog': {'total_anchor_length_pairs': plan['full_catalog_anchor_count'],
            'selection_prompts_per_length': 839, 'excluded_prompts_per_length': 154,
            'domains': [{'core_length': d['core_length'], 'anchor_target_count': d['anchor_target_count']} for d in inputs['domains']],
            'completeness_argument': 'Any guess covering at least155 of993 prompts must hit at least one of any selected839 banks. '
                                    'All eligible guesses within two edits of their targets therefore contain every possible improvement. '
                                    'The full global alphabet and all993 scoring banks are retained.'},
        'count_only_measurements': {'anchors': len(counts), 'completed_neighborhood_counts': len(counts),
            'summed_survivors_before_cross_anchor_deduplication': sum(c['survivor_count'] for c in cases),
            'native_generation_seconds_sum': sum(c['native']['generation_seconds'] for c in counts),
            'process_wall_seconds_sum': sum(c['wall_seconds'] for c in counts),
            'peak_generator_working_set_bytes': max(c['native']['peak_working_set_bytes'] for c in counts),
            'scope': 'Complete within each of20 fixed anchor neighborhoods after no-x/no-z and certified positional filtering. '
                     'No full survivor list is saved or globally scored by count-only measurements. Counts may overlap across anchors.'},
        'scored_stream': {'chunks': len(chunks), 'survivor_score_visits': visits,
            'fresh_global_scores': cache_kinds['computed'], 'reused_score_visits': visits-cache_kinds['computed'],
            'cache_kinds': dict(cache_kinds),
            'controller_complete_anchors': sum(a['complete'] for a in state['anchors'].values()),
            'controller_complete_anchor_ids': [key for key, a in state['anchors'].items() if a['complete']],
            'scoring_seconds': scoring_seconds, 'observed_score_visits_per_scoring_second': visits/scoring_seconds,
            'native_generation_seconds_sum': sum(r['native_summary']['generation_seconds'] for r in chunks),
            'generator_process_wall_seconds_sum': sum(r['generation_wall_seconds'] for r in chunks),
            'run_elapsed_seconds_sum': run_seconds, 'run_elapsed_seconds': [r['elapsed_seconds'] for _, r in runs],
            'cache_startup_seconds_sum_separate': sum(r['cache_stats']['startup_seconds'] for _, r in runs),
            'peak_generator_working_set_bytes': max(r['native_summary']['peak_working_set_bytes'] for r in chunks),
            'scope': 'Every emitted survivor in committed chunks was globally scored or identity-matched cache reused before cursor advancement. '
                     'Repeated visits are counted, and the baseline initialization lookup is excluded. Run timers exclude cache startup and all audit/implementation time.'},
        'triangle_bound_census': {'evidence': ref(triangle_path), 'anchors': len(cases),
            'whole_balls_closed_against_154': len(closed), 'closed_case_ids': [c['case_id'] for c in closed],
            'remaining_balls': len(open_cases),
            'summed_survivors_in_closed_balls': sum(c['survivor_count'] for c in closed),
            'summed_survivors_in_unclosed_balls': sum(c['survivor_count'] for c in open_cases),
            'seconds': triangle['total_seconds'],
            'scope': 'Separate whole-ball coverage certificates; they are not applied to the controller state in this report. '
                     'A bound above154 is not a feasible guess score and does not close the ball.'},
        'disjoint_ball_packing': packings,
        'cases': cases,
        'storage_and_memory': {'survivor_cache_bytes': cache_path.stat().st_size,
            'survivor_cache_retained_rows': retained_rows, 'survivor_cache_main_file_limit_bytes': plan['cache_main_file_limit_bytes'],
            'frozen_baseline_bytes': Path(plan['baseline_snapshot']['path']).stat().st_size,
            'cache_evicted_rows': sum(r['cache_stats']['evicted_rows'] for _, r in runs),
            'generated_variant_archive_saved': False,
            'scope': 'Native per-process peak working sets are measured, not simultaneous whole-pipeline RAM. '
                     'The cache cap applies to the main survivor SQLite file; its temporary rollback journal and frozen baseline are separate.'},
        'decision': {'full_rollout_started': False, 'recommend_full_rollout_now': False,
            'reason': 'Filtered generation is fast, but complete global scoring remains the measured bottleneck. '
                      'The pilot leaves substantial candidate volume after filters and does not establish a practical full-catalog runtime.',
            'next_focus': 'Reduce or amortize global scoring, or tighten whole-ball bounds, before scaling the exact controller.'},
        'validation_scope': {'exact_chunk_intervals_replayed': audit['replayed_chunks'],
            'score_rows_reconstructed_from_retained_cache': audit['score_rows_reconstructed'],
            'distinct_scored_inputs_reconstructed': audit['distinct_scored_inputs'],
            'independent_full_index_rescores': audit['independent_full_index_rescore_count'],
            'full_index_rescore_scope': '64 deterministic saved witnesses plus the maras baseline; not all 4,593 fresh results.',
            'complete_count_only_neighborhoods_repeated': len(audit['count_only_cases_replayed']),
            'count_only_scope': 'All20 records checked for identity/schema/completion; four complete native count-only runs independently repeated.',
            'triangle_unions_independently_recomputed': len(audit['triangle_cases_independently_recomputed'])},
        'limitations': ['The20 fixed anchors are a benchmark design, not a representative sample for whole-catalog runtime projection.',
            'Per-anchor survivor totals can double-count guesses; the disjoint packing is a separate rigorous lower bound within this cohort.',
            'Neither benchmark anchor counts nor cursor counts are percentages of the work required to prove optimality.',
            'Exact scores mean potential historical Deep-cut matches under the chosen model, not observed live-game correction selection.'],
        'evidence': {'plan': ref(plan_path), 'state': ref(state_path), 'count_summary': ref(count_summary_path),
            'runs': [ref(p) for p, _ in runs], 'production_audit': ref(audit_path),
            'audited_state_snapshot': audit['state_snapshot'],
            'native_fixture_audit': plan['native_audit'],
            'controller_cache_tests': ref(folder/'validation/controller-cache-tests.json'),
            'report_implementation': ref(__file__)},
    }
    assert state_path.read_bytes() == initial_state_bytes, 'Search state changed during reporting'
    save(folder / 'result.json', result)
    write_readme(folder, result)
    return result


def write_readme(folder, r):
    generation = r['count_only_measurements']; scored = r['scored_stream']; tri = r['triangle_bound_census']
    storage = r['storage_and_memory']; packing = r['disjoint_ball_packing']['triangle_unclosed_anchors_only']
    best = r['best_verified_single']
    text = f'''# Selected-bank search with final x/z exclusion

The integrated, bounded pilot is complete. **`{best['raw']}` remains the best verified
guess at {best['coverage']}/993.** Full optimization is unresolved, and no full-catalog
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
**{generation['summed_survivors_before_cross_anchor_deduplication']:,} surviving guesses** in
**{generation['native_generation_seconds_sum']:.3f} seconds** of native generation
({generation['process_wall_seconds_sum']:.3f} seconds summed process wall time).
These counts deduplicate within each neighborhood and can overlap across anchors.
Count-only measurements do not globally score their survivors or advance the
scored-search checkpoints.

The exact scored stream committed **{scored['chunks']} chunks** and
**{scored['survivor_score_visits']:,} score visits**: {scored['fresh_global_scores']:,} fresh
global scores and {scored['reused_score_visits']} reused results. Four anchor neighborhoods
were completely processed by the controller. Score calculation/cache handling
took **{scored['scoring_seconds']:.3f} seconds**. The two bounded runs took
{scored['run_elapsed_seconds'][0]:.3f} and {scored['run_elapsed_seconds'][1]:.3f} seconds,
excluding cache startup and audit/implementation time. The observed score-stage
rate was {scored['observed_score_visits_per_scoring_second']:.1f} visits/second for these inputs;
it is not a whole-catalog runtime forecast.

Full candidate arrays remained in RAM. Saved chunks contain counts, cursor
intervals, ordered digests and a small score-audit sample. Their exact survivors
can be regenerated from the pinned native binary, inputs and cursor interval.
The controller advances a cursor only after every emitted survivor is scored
or its identity-matched score is reused and committed.

## Separate whole-neighborhood bounds

The triangle-inequality census closes **{tri['whole_balls_closed_against_154']} of 20 anchor
balls** against beating 154. If a candidate lies within two edits of anchor A,
any answer it matches lies within four edits of A. The union of prompt postings
for those answers therefore bounds the entire anchor ball.

Those separate certificates have not modified the main controller's four
completed-anchor records. The {tri['remaining_balls']} unclosed balls still contain a summed
**{tri['summed_survivors_in_unclosed_balls']:,} filtered survivors** before cross-anchor
deduplication. A greedy selection of mutually disjoint radius-two balls among
them proves at least **{packing['distinct_surviving_core_lower_bound']:,} distinct surviving
guesses within this benchmark cohort**. Pairwise anchor distances and selected
cases are in [result.json](result.json). This lower bound is on candidate volume,
not on coverage or global runtime; the greedy packing need not be largest.

## Storage and verification

The survivor cache occupies {storage['survivor_cache_bytes']:,} bytes and retains
{storage['survivor_cache_retained_rows']:,} results, within its 50 MiB main-file cap. The frozen
baseline cache separately occupies {storage['frozen_baseline_bytes']:,} bytes. Temporary
SQLite rollback-journal space is additional. No full variant archive is saved.

The largest native generator peak working set was
{generation['peak_generator_working_set_bytes']:,} bytes during count-only measurements;
the scored chunks peaked at {scored['peak_generator_working_set_bytes']:,} bytes in their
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
'''
    (folder / 'README.md').write_text(text, encoding='utf-8')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=DEFAULT)
    parser.add_argument('--audit', type=Path)
    args = parser.parse_args()
    audit_path = args.audit or args.output / 'validation/production-independent.json'
    result = report(args.output, audit_path)
    print(json.dumps({'best': result['best_verified_single'],
        'count_only': result['count_only_measurements'],
        'scored_stream': result['scored_stream'],
        'distinct_open_cohort_lower_bound': result['disjoint_ball_packing']['triangle_unclosed_anchors_only']['distinct_surviving_core_lower_bound']}))
