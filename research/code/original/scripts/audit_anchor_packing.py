"""Narrow independent check of the benchmark's disjoint-ball lower bounds."""
import hashlib
import json
from pathlib import Path
from datetime import datetime, timezone
from audit_single_threshold_search import distance

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / 'outputs/global-search-max8/anchor-filtered-no-xz-001'


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def checked(row):
    path = Path(row['path']); assert sha(path) == row['sha256']
    return path


def ref(path):
    return {'path': str(path), 'sha256': sha(path)}


def main():
    path = FOLDER / 'result.json'; result = read(path)
    assert sha(path) == 'bd67098f2f6970bd05a52acb67bdb0f69cd129dd63cd5c721011bf3761c4aa3a'
    audit = read(checked(result['evidence']['production_audit']))
    assert audit['status'] == 'passed'
    assert checked(result['evidence']['state']) == FOLDER / 'state.json'
    assert audit['state_sha256'] == sha(FOLDER / 'state.json')
    counts = read(checked(result['evidence']['count_summary']))
    tri_path = checked(result['triangle_bound_census']['evidence']); tri = read(tri_path)
    assert checked(audit['triangle_receipt']) == tri_path
    triangles = {r['case_id']: r for r in tri['cases']}
    assert len(triangles) == 20
    cases = []
    audited_counts = {r['case_id']: r for r in audit['whole_anchor_count_measurements']}
    for reference in counts['receipts']:
        r = read(checked(reference)); n = r['native']; case = r['case']
        assert n['complete'] is True and n['count_only'] is True and n['stop_reason'] is None
        assert n['survivors'] == [] and n['core_length'] == case['core_length']
        assert n['target_hex'] == case['target'].encode().hex()
        assert n['start_cursor'] == 0 and n['fixed_residual_cutoff'] == 79
        assert n['excluded_final_characters'] == 'xz' and n['raw_length'] == 8
        assert audited_counts[case['case_id']]['receipt'] == reference
        assert audited_counts[case['case_id']]['survivors'] == n['survivor_count']
        cases.append({**case, 'survivor_count': n['survivor_count']})
    assert {c['case_id'] for c in cases} == set(triangles)
    reports = []
    for key in ('all_twenty_anchors', 'triangle_unclosed_anchors_only'):
        cohort = [c for c in cases if key == 'all_twenty_anchors' or
                  triangles[c['case_id']]['whole_anchor_ball_coverage_upper_bound'] > 154]
        selected, pairs = [], []
        for length in (7, 8):
            group = []
            ordered = sorted((c for c in cohort if c['core_length'] == length),
                             key=lambda c: (-c['survivor_count'], c['case_id']))
            for candidate in ordered:
                distances = [(other, distance(candidate['target'], other['target'])) for other in group]
                if any(value <= 4 for other, value in distances):
                    continue
                for other, value in distances:
                    assert value > 4
                    pairs.append({'case_a': other['case_id'], 'case_b': candidate['case_id'],
                                  'core_length': length, 'anchor_distance': value})
                group.append(candidate)
            selected.extend(group)
        stored = result['disjoint_ball_packing'][key]
        actual_selected = [{k: c[k] for k in ('case_id', 'core_length', 'target', 'survivor_count')} for c in selected]
        assert actual_selected == stored['selected_cases']
        assert pairs == stored['pairwise_distance_checks']
        lower = sum(c['survivor_count'] for c in selected)
        assert lower == stored['distinct_surviving_core_lower_bound']
        reports.append({'cohort': key, 'cohort_anchors': len(cohort), 'selected_anchors': len(selected),
                        'independent_pair_distances': pairs, 'distinct_survivor_lower_bound': lower,
                        'summed_cohort_survivors': sum(c['survivor_count'] for c in cohort)})
    assert reports[-1]['distinct_survivor_lower_bound'] == 1289467
    assert reports[-1]['summed_cohort_survivors'] == 1310843
    assert result['whole_domain_optimality_proven'] is False and result['new_global_upper_bound'] is None
    assert result['decision']['full_rollout_started'] is False
    receipt = {'status': 'passed', 'created_utc': datetime.now(timezone.utc).isoformat(),
        'result': ref(path), 'production_audit': result['evidence']['production_audit'],
        'count_summary': result['evidence']['count_summary'], 'triangle_receipt': ref(tri_path),
        'implementation': ref(Path(__file__).resolve()),
        'independent_distance_oracle': ref(ROOT / 'scripts/audit_single_threshold_search.py'),
        'packings': reports,
        'proof': 'Every two selected same-length anchors are more than four unit unrestricted Damerau edits apart. '
                 'A common radius-two candidate would contradict the triangle inequality. Final filters preserve '
                 'disjointness. Across lengths, cores differ in length; canonical length-seven raw representatives '
                 'end in s and eligible length-eight representatives do not, so raw representatives cannot collide.',
        'scope': 'The1289467 figure is a rigorous lower bound on distinct filtered candidates within the twelve '
                 'benchmark balls not closed by the separate triangle bounds. It is not a global coverage bound, '
                 'a number of necessary future score computations, a whole-catalog size estimate, or a runtime '
                 'projection. It depends on validated complete per-ball counts; four of20 counts were independently '
                 'rerun in the production audit, with all20 metadata/completion records checked. The greedy packing '
                 'need not be largest. No generation, global scoring, or search/cache mutation was performed.'}
    output = FOLDER / 'validation/packing-independent.json'
    assert not output.exists()
    output.write_text(json.dumps(receipt, ensure_ascii=True, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'status': 'passed', 'lower_bound': reports[-1]['distinct_survivor_lower_bound'],
                      'receipt_sha256': sha(output), 'pair_distances_checked': sum(len(r['independent_pair_distances']) for r in reports)}))


if __name__ == '__main__':
    main()
