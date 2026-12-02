"""Independent feature/candidate and full-index score audit for the10k pilot.

Saved scores are all reconciled with retained cache payloads. A deterministic
subset is separately rescored with unrestricted Damerau over the original index.
"""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
from fractions import Fraction
import importlib
import sqlite3
import statistics
import struct
import time

from rapidfuzz import process
from rapidfuzz.distance import DamerauLevenshtein
from validate_anchor_benchmark import ROOT, read, sha, records

BASE = ROOT / 'outputs/global-search-max8/positional-candidates-no-xz-001'
INDEX = ROOT / 'outputs/global-deepcut-max8/index'
ALPHABET = set('abcdefghijklmnopqrstuvwy')
_HEURISTIC_PREPARED = {}


def ref(path):
    return {'path': str(Path(path).resolve()), 'sha256': sha(path)}


def checked(item):
    path = Path(item['path']); assert sha(path) == item['sha256'], path
    return path


def jsonl(path):
    return [json.loads(line) for line in Path(path).read_text(encoding='utf-8').splitlines() if line]


def canonical_digest(rows):
    text = '\n'.join(json.dumps(r, sort_keys=True, ensure_ascii=True, separators=(',', ':')) for r in rows)
    return hashlib.sha256(text.encode()).hexdigest()


def read_db(path):
    db = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro&immutable=1', uri=True)
    db.row_factory = sqlite3.Row; db.execute('PRAGMA query_only=ON')
    assert db.execute('PRAGMA quick_check').fetchone()[0] == 'ok'
    return db


def check_candidates(rows):
    assert len(rows) == 10000 and Counter(r['core_length'] for r in rows) == {7: 5000, 8: 5000}
    seen = set()
    for i, row in enumerate(rows):
        assert row['candidate_id'] == i and row['budget'] == 2
        raw, core, length = row['raw'], row['core'], row['core_length']
        assert length in (7, 8) and len(core) == length and set(core) <= ALPHABET
        assert len(raw) == 8 and raw == (core + 's' if length == 7 else core)
        assert (raw[:-1] if raw.endswith('s') else raw) == core
        assert (core, 2) not in seen; seen.add((core, 2))
        assert isinstance(row['proposal_method'], str) and row['proposal_method']
        assert math.isfinite(row['heuristic_score'])
    return seen


def brief_score(raw, core, budget, mask, matched):
    return {'raw': raw, 'core': core, 'budget': budget, 'coverage_count': mask.bit_count(),
            'matched_target_count': matched, 'prompt_ids': [q for q in range(993) if mask >> q & 1]}


def check_score(row, candidate):
    for key in ('candidate_id', 'raw', 'core', 'core_length', 'budget', 'proposal_method', 'heuristic_score'):
        assert row[key] == candidate[key]
    qids = row['prompt_ids']
    assert qids == sorted(set(qids)) and all(type(q) is int and 0 <= q < 993 for q in qids)
    assert len(qids) == row['coverage_count']
    mask = bytes.fromhex(row['mask_hex'])
    assert len(mask) == 125 and int.from_bytes(mask, 'little') == sum(1 << q for q in qids)
    assert type(row['matched_target_count']) is int and row['matched_target_count'] >= 0
    assert (row['matched_target_count'] == 0) == (not qids)
    assert type(row['cache_hit']) is bool
    for key in ('elapsed_seconds', 'original_compute_seconds', 'original_native_seconds'):
        assert math.isfinite(row[key]) and row[key] >= 0


def rational_fixture_model(source, length, prompt_count):
    """Separate direct occurrence formula, with exact rational accumulation."""
    eligible = [(target, qids) for target, qids in source if length-2 <= len(target) <= length+2]
    counts = [sum(q in qids for _, qids in eligible) for q in range(prompt_count)]
    orders = {k: [defaultdict(Fraction) for _ in range(length-k+1)] for k in (1, 2, 3)}
    other = {k: [Fraction(0) for _ in range(length-k+1)] for k in (2, 3)}
    cv_rows = [defaultdict(Fraction) for _ in range(length-1)]
    kernel = ((-2, 1), (-1, 2), (0, 3), (1, 2), (2, 1))
    def category(c):
        return 'V' if c in 'aeiou' else 'C' if 'a' <= c <= 'z' else 'O'
    for target, qids in eligible:
        weight = sum((Fraction(1, counts[q]) for q in qids), Fraction(0))
        for order in (1, 2, 3):
            for start in range(len(target)-order+1):
                gram = target[start:start+order]
                positions = [(start+d, value) for d, value in kernel if 0 <= start+d <= length-order]
                denominator = sum(value for _, value in positions)
                for p, value in positions:
                    mass = weight * Fraction(value, (len(target)-order+1)*denominator)
                    if order == 1 or set(gram) <= ALPHABET:
                        orders[order][p][gram] += mass
                    else:
                        other[order][p] += mass
                    if order == 2:
                        cv_rows[p][''.join(map(category, gram))] += mass
    return counts, orders, other, cv_rows


def audit_feature_fixtures(builder):
    mixed = [('aabcde', (0, 1)), ('aaxyzz', (0,)), ('zxabcde', (0, 2)),
             ('abcde', (3,)), ('abcdefghij', (4,)), ('abcdefghijk', (5,)),
             ('ab猫def', (2,)), ('abc', (6,))]
    fixture_sets = [('unequal_prompt_banks_and_length_boundaries', mixed, 7),
                    ('excluded_proposal_letters_retained_as_targets', [('xzxzxzx', (0,)), ('猫猫猫猫猫猫猫', (1,))], 3),
                    ('joint_grams_are_same_answer', [('aaaaaaa', (0,)), ('bbbbbbb', (0,))], 2)]
    cases = []
    for name, source, count in fixture_sets:
        for length in (7, 8):
            actual = builder.build_feature_model(source, length, count)
            counts, orders, other, cv_rows = rational_fixture_model(source, length, count)
            assert actual['eligible_prompt_target_counts'] == counts
            assert actual['nonempty_eligible_prompts'] == sum(n > 0 for n in counts)
            assert actual['eligible_target_count'] == sum(abs(len(t)-length) <= 2 for t, _ in source)
            tables = [(actual['position_counts'], orders[1]), (actual['bigram_counts'], orders[2]),
                      (actual['trigram_counts'], orders[3]), (actual['cv_bigram_counts'], cv_rows)]
            entries = 0
            for observed, expected in tables:
                assert len(observed) == len(expected)
                for a, b in zip(observed, expected):
                    assert set(a) == set(b)
                    for key, value in b.items():
                        assert math.isclose(a[key], float(value), rel_tol=1e-12, abs_tol=1e-12)
                        entries += 1
            for order, key in ((2, 'bigram_other_mass'), (3, 'trigram_other_mass')):
                assert all(math.isclose(a, float(b), rel_tol=1e-12, abs_tol=1e-12)
                           for a, b in zip(actual[key], other[order]))
            nonempty = sum(n > 0 for n in counts)
            assert math.isclose(actual['weight_sum'], nonempty, abs_tol=1e-12)
            assert all(math.isclose(mass, nonempty, abs_tol=1e-12) for mass in actual['feature_mass'].values())
            if name == 'joint_grams_are_same_answer':
                assert all('ab' not in row and 'ba' not in row for row in actual['bigram_counts'])
            cases.append({'fixture': name, 'core_length': length, 'all_feature_entries_checked': entries,
                          'nonempty_eligible_prompts': nonempty})
    return cases


def independent_heuristic(model, core):
    """Evaluate the documented formula without using the builder's scorer."""
    if id(model) not in _HEURISTIC_PREPARED:
        alphabet = sorted(ALPHABET); position = []
        for row in model['position_counts']:
            total = sum(row.get(c, 0) + 0.01 for c in alphabet)
            position.append({c: (row.get(c, 0) + 0.01)/total for c in alphabet})
        prefixes = {}
        for name in ('bigram_counts', 'trigram_counts', 'cv_bigram_counts'):
            prefix_rows = []
            for row in model[name]:
                totals = defaultdict(float)
                for gram, mass in row.items(): totals[gram[:-1]] += mass
                prefix_rows.append(totals)
            prefixes[name] = prefix_rows
        _HEURISTIC_PREPARED[id(model)] = model, position, prefixes
    _, position, prefixes = _HEURISTIC_PREPARED[id(model)]
    parts = dict(position=0.0, bigram=0.0, trigram=0.0, cv_bigram=0.0)
    category = lambda c: 'V' if c in 'aeiou' else 'C' if 'a' <= c <= 'z' else 'O'
    for p, c in enumerate(core):
        pos = position[p][c]; pair = pos
        parts['position'] += math.log(pos)
        if p:
            a = core[p-1]; row = model['bigram_counts'][p-1]
            denominator = prefixes['bigram_counts'][p-1][a] + 0.2
            pair = (row.get(a+c, 0) + 0.2*pos)/denominator
            parts['bigram'] += math.log(pair)
            ca, cc = category(a), category(c); row = model['cv_bigram_counts'][p-1]
            cv_prior = sum(value for char, value in position[p].items() if category(char) == cc)
            denominator = prefixes['cv_bigram_counts'][p-1][ca] + 0.2
            parts['cv_bigram'] += math.log((row.get(ca+cc, 0) + 0.2*cv_prior)/denominator)
        if p >= 2:
            ab = core[p-2:p]; row = model['trigram_counts'][p-2]
            denominator = prefixes['trigram_counts'][p-2][ab] + 0.2
            parts['trigram'] += math.log((row.get(ab+c, 0) + 0.2*pair)/denominator)
    value = (parts['position'] + 0.6*parts['bigram'] + 0.8*parts['trigram'] + 0.15*parts['cv_bigram'])/len(core)
    return value, parts


def audit_generation(folder, output):
    started = time.perf_counter(); assert not output.exists()
    generation_path = folder / 'generation.json'; generation = read(generation_path)
    candidates_path = folder / 'candidates.jsonl'; candidates = jsonl(candidates_path); keys = check_candidates(candidates)
    assert generation['candidate_count'] == 10000 and generation['candidates_sha256'] == sha(candidates_path)
    assert generation['scored_candidates'] == 0 and not generation['existing_caches_modified']
    assert generation['profile'] == 'compact_without_x_or_z' and generation['raw_character_cap'] == 8
    for item in generation['bindings'].values(): checked(item)
    metadata = read(checked(generation['bindings']['index_metadata']))
    for key in ('source_sha256', 'index_identity', 'model_version', 'rules', 'prompt_count'):
        assert generation[key] == metadata[key]
    assert metadata['prompt_count'] == 993
    for name, binding_key in (('targets.bin', 'targets'), ('memberships.bin', 'memberships'), ('questions.json', 'questions')):
        assert generation['bindings'][binding_key]['sha256'] == metadata['files'][name]['sha256']
    old_keys = set()
    for item in generation['prior_cache_bindings']:
        db = read_db(checked(item)); current = set(db.execute(f"SELECT DISTINCT core,budget FROM {item['table']} WHERE budget=2"))
        current = {(r[0], r[1]) for r in current}; db.close()
        assert len(current) == item['budget2_keys']; old_keys.update(current)
    prior = read(checked(generation['bindings']['prior_evaluated_keys']))
    assert prior['budget'] == 2 and prior['keys'] == sorted(core for core, _ in old_keys)
    assert len(old_keys) == generation['prior_budget2_keys'] and not old_keys.intersection(keys)
    feature_path = checked(generation['bindings']['feature_model']); feature = read(feature_path)
    assert feature['config'] == generation['config']
    config = feature['config']
    assert config['proposal_alphabet'] == ''.join(sorted(ALPHABET)) and config['selected_per_length'] == 5000
    assert config['shift_kernel'] == {'-2': 1, '-1': 2, '0': 3, '1': 2, '2': 1}
    assert config['feature_weights'] == {'position': 1.0, 'bigram': 0.6, 'trigram': 0.8, 'cv_bigram': 0.15}
    assert config['position_pseudocount_per_allowed_letter'] == 0.01 and config['conditional_backoff_strength'] == 0.2
    models = {r['core_length']: r for r in feature['domains']}; assert set(models) == {7, 8}
    counts = {length: [0]*993 for length in models}; histograms = {length: Counter() for length in models}
    for _, target, qids in records(INDEX, metadata):
        for length in models:
            if abs(len(target)-length) <= 2:
                histograms[length][len(target)] += 1
                for qid in qids: counts[length][qid] += 1
    for length, model in models.items():
        assert model['eligible_prompt_target_counts'] == counts[length]
        assert model['eligible_target_length_histogram'] == {str(k): v for k, v in histograms[length].items()}
        assert model['eligible_target_count'] == sum(histograms[length].values())
        assert model['source_records_read_per_pass'] == metadata['target_count']
        nonempty = sum(v > 0 for v in counts[length])
        assert model['nonempty_eligible_prompts'] == nonempty
        assert math.isclose(model['weight_sum'], nonempty, rel_tol=1e-9, abs_tol=1e-8)
        recomputed_mass = {'position': sum(sum(r.values()) for r in model['position_counts']),
            'bigram': sum(sum(r.values()) for r in model['bigram_counts']) + sum(model['bigram_other_mass']),
            'trigram': sum(sum(r.values()) for r in model['trigram_counts']) + sum(model['trigram_other_mass']),
            'cv_bigram': sum(sum(r.values()) for r in model['cv_bigram_counts'])}
        for key, value in recomputed_mass.items():
            assert math.isclose(value, nonempty, rel_tol=1e-9, abs_tol=1e-8)
            assert math.isclose(value, model['feature_mass'][key], rel_tol=1e-12)
        assert any('x' in row or 'z' in row for row in model['position_counts'])
    builder = importlib.import_module('build_positional_candidate_pilot')
    fixtures = audit_feature_fixtures(builder)
    # Cache only the independent formula result by core; every saved proposal is checked.
    for candidate in candidates:
        value, parts = independent_heuristic(models[candidate['core_length']], candidate['core'])
        assert math.isclose(value, candidate['heuristic_score'], rel_tol=1e-12, abs_tol=1e-12)
        assert set(parts) == set(candidate['heuristic_components'])
        assert all(math.isclose(value, candidate['heuristic_components'][key], rel_tol=1e-12, abs_tol=1e-12)
                   for key, value in parts.items())
    replayed = []
    for length in (7, 8):
        selected, stats = builder.propose(models[length], old_keys, generation['seed']+length)
        expected = [r for r in candidates if r['core_length'] == length]
        for observed, stored in zip(selected, expected):
            assert observed == {k: v for k, v in stored.items() if k != 'candidate_id'}
        saved_stats = next(r for r in generation['domains'] if r['core_length'] == length)
        assert {k: v for k, v in stats.items() if k != 'elapsed_seconds'} == {k: v for k, v in saved_stats.items() if k != 'elapsed_seconds'}
        replayed.append({'core_length': length, 'exact_candidates_reproduced': len(selected),
                         'elapsed_seconds': stats['elapsed_seconds']})
    assert sha(Path(builder.__file__)) == generation['bindings']['implementation']['sha256']
    for item in generation['prior_cache_bindings']: checked(item)
    receipt = {'status': 'passed', 'created_utc': datetime.now(timezone.utc).isoformat(),
        'implementation': ref(__file__), 'generation_sha256': sha(generation_path),
        'candidates_sha256': sha(candidates_path), 'feature_model': ref(feature_path),
        'source_sha256': generation['source_sha256'], 'index_identity': generation['index_identity'],
        'candidate_count': 10000, 'candidate_core_length_counts': {'7': 5000, '8': 5000},
        'prior_core_budget2_keys_excluded': len(old_keys), 'all_candidates_eligible_unique_and_novel': True,
        'independent_census_of_all_original_target_records': metadata['target_count'],
        'feature_fixtures': fixtures, 'all10000_heuristic_scores_independently_recomputed': True,
        'deterministic_proposal_replays': replayed, 'elapsed_seconds': time.perf_counter()-started,
        'scope': 'Exact rational toy fixtures verify all feature cells and mass conservation; original-index census verifies production eligibility, bank counts and histograms; stored feature mass is reconciled. Production feature cells are not all independently rebuilt. All10000 heuristic scores use a separate formula; exact same-code deterministic proposal replay validates provenance, not an independent second proposal algorithm. No global coverage scoring or optimality claim is made.'}
    output.write_text(json.dumps(receipt, ensure_ascii=True, indent=2)+'\n', encoding='utf-8')
    return receipt


def audit_production(folder, output):
    started = time.perf_counter(); assert not output.exists()
    result_path = folder / 'result.json'; initial_result_hash = sha(result_path); result = read(result_path)
    plan = read(checked(result['evidence']['score_plan'])); plan_hash = sha(folder / 'score-plan.json')
    candidates = jsonl(checked(result['evidence']['candidates'])); candidate_keys = check_candidates(candidates)
    generation_path = checked(result['evidence']['generation']); generation = read(generation_path)
    scores = jsonl(checked(result['evidence']['scores']))
    assert len(scores) == len(candidates) == result['candidate_count'] == plan['candidate_count'] == 10000
    generation_audit_path = folder / 'validation/generation-independent.json'; ga = read(generation_audit_path)
    assert ga['status'] == 'passed' and ga['generation_sha256'] == sha(generation_path)
    assert ga['candidates_sha256'] == sha(folder / 'candidates.jsonl')
    assert plan['generation_sha256'] == sha(generation_path) and plan['candidates_sha256'] == sha(folder / 'candidates.jsonl')
    assert plan['profile'] == result['profile'] == 'compact_without_x_or_z'
    assert result['status'] == 'scoring_complete' and not result['whole_domain_complete']
    assert not result['whole_domain_optimality_proven'] and not plan['optimality_claim']
    metadata = read(INDEX / 'metadata.json')
    for field in ('source_sha256', 'index_identity', 'model_version'):
        assert result[field] == plan[field] == generation[field] == metadata[field]
    assert generation['rules'] == metadata['rules'] and generation['prompt_count'] == result['prompt_count'] == 993
    for name, item in metadata['files'].items():
        assert sha(INDEX / name) == item['sha256']
    controller = ROOT / 'scripts/run_positional_candidate_pilot.py'
    assert sha(controller) == plan['implementation_sha256']
    assert sha(ROOT / 'scripts/anchor_score_cache.py') == plan['cache_implementation_sha256']
    assert sha(ROOT / 'scripts/global_deepcut_scorer.exe') == plan['native_sha256']
    test_path = folder / 'validation/scoring-controller-tests.json'; tests = read(test_path)
    assert tests['status'] == 'passed' and tests['tests_run'] == 4
    for name, expected in tests['bindings'].items():
        assert sha(ROOT / name) == expected
    old_keys = set()
    for reference in plan['prior_immutable_files']:
        path = checked(reference); db = read_db(path)
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        table = 'queries' if 'queries' in tables else 'scores'
        old_keys.update((r['core'], r['budget']) for r in db.execute(f'SELECT core,budget FROM {table}'))
        db.close()
    assert not old_keys.intersection(candidate_keys)
    flattened = []; chunk_intervals = []; elapsed = 0
    assert len(result['evidence']['chunks']) == 40
    for i, reference in enumerate(result['evidence']['chunks']):
        chunk = read(checked(reference)); start = i * 250; end = start + 250
        assert chunk['format'] == plan['format'] == result['format'] == 'positional-candidate-score-v1'
        assert chunk['plan_sha256'] == plan_hash and (chunk['start'], chunk['end']) == (start, end)
        assert chunk['candidate_digest'] == canonical_digest(candidates[start:end])
        assert len(chunk['scores']) == 250 and chunk['elapsed_seconds'] > 0
        for row, candidate in zip(chunk['scores'], candidates[start:end]):
            check_score(row, candidate)
        flattened.extend(chunk['scores']); elapsed += chunk['elapsed_seconds']
        chunk_intervals.append({'start': start, 'end': end, 'receipt': reference})
    assert flattened == scores and elapsed == result['score_stage_seconds']
    cache_path = folder / 'scores.sqlite'; cache_hash = sha(cache_path); db = read_db(cache_path)
    assert cache_path.stat().st_size <= plan['cache_limit_bytes'] == 50 * 1024 * 1024
    cache_meta = {r['key']: json.loads(r['value']) for r in db.execute('SELECT * FROM metadata')}
    assert cache_meta['cache_format'] == 'anchor-score-cache-v1'
    for field in ('source_sha256', 'index_identity', 'model_version'):
        assert cache_meta[field] == metadata[field]
    assert db.execute('SELECT count(*) FROM scores').fetchone()[0] == 10000
    for row in scores:
        cached = db.execute('SELECT * FROM scores WHERE core=? AND budget=?', (row['core'], 2)).fetchone()
        assert cached is not None and bytes(cached['mask']).hex() == row['mask_hex']
        assert cached['matched_target_count'] == row['matched_target_count']
        assert cached['compute_seconds'] == row['original_compute_seconds']
        assert cached['native_seconds'] == row['original_native_seconds']
        core = row['core'].encode(); payload = struct.pack('<II', len(core), 2) + core + bytes(cached['mask'])
        payload += struct.pack('<Qdd', cached['matched_target_count'], cached['compute_seconds'], cached['native_seconds'])
        assert hashlib.sha256(payload).digest() == bytes(cached['checksum'])
    db.close()
    ranking = sorted(scores, key=lambda r: (-r['coverage_count'], r['raw']))
    assert ranking[:20] == result['top_20'] and ranking[0] == result['batch_best']
    assert result['above_incumbent'] == sum(r['coverage_count'] > 154 for r in scores)
    assert result['fresh_scores_in_receipts'] == sum(not r['cache_hit'] for r in scores)
    assert result['cache_reuses_in_receipts'] == sum(r['cache_hit'] for r in scores)
    baseline = result['baseline']; assert (baseline['raw'], baseline['core'], baseline['budget']) == ('maras', 'mara', 1)
    assert baseline['coverage_count'] == 154
    assert result['best_known'] == (ranking[0] if ranking[0]['coverage_count'] > 154 else baseline)
    for entry in result['per_core_length']:
        group = [r for r in ranking if r['core_length'] == entry['core_length']]
        values = [r['coverage_count'] for r in group]
        assert len(group) == entry['candidate_count'] == 5000 and entry['best'] == group[0]
        assert entry['mean_coverage'] == statistics.mean(values) and entry['median_coverage'] == statistics.median(values)
        assert entry['at_least_100'] == sum(v >= 100 for v in values)
        assert entry['above_incumbent'] == sum(v > 154 for v in values)
    print(json.dumps({'candidate_rows_and_cache_payloads_verified': 10000}), flush=True)
    selected = {row['raw']: row for row in ranking[:10]}
    sample = sorted(scores, key=lambda r: hashlib.sha256(('positional-audit-2026120202:' + r['raw']).encode()).digest())[:40]
    selected.update({r['raw']: r for r in sample}); selected['maras'] = baseline
    buckets = defaultdict(list)
    for _, target, postings in records(INDEX, metadata):
        if 3 <= len(target) <= 10:
            buckets[len(target)].append((target, sum(1 << q for q in postings)))
    domains = {}
    for length, radius in ((4, 1), (7, 2), (8, 2)):
        domain = [row for n in range(length-radius, length+radius+1) for row in buckets[n]]
        domains[length] = domain, [r[0] for r in domain]
    independently_scored = []
    for expected in selected.values():
        domain, words = domains[len(expected['core'])]; mask, matched = 0, 0
        for _, distance, j in process.extract_iter(expected['core'], words,
                scorer=DamerauLevenshtein.distance, score_cutoff=expected['budget']):
            mask |= domain[j][1]; matched += 1
        actual = brief_score(expected['raw'], expected['core'], expected['budget'], mask, matched)
        assert all(expected[key] == value for key, value in actual.items()), expected['raw']
        independently_scored.append(actual)
    assert sha(cache_path) == cache_hash and sha(result_path) == initial_result_hash
    for reference in plan['prior_immutable_files']:
        checked(reference)
    receipt = {'status': 'passed', 'created_utc': datetime.now(timezone.utc).isoformat(),
        'implementation': ref(__file__), 'independent_index_reader': ref(ROOT / 'scripts/validate_anchor_benchmark.py'),
        'result': ref(result_path), 'score_plan': result['evidence']['score_plan'],
        'generation_audit': ref(generation_audit_path), 'scoring_controller_tests': ref(test_path),
        'source_sha256': metadata['source_sha256'], 'index_identity': metadata['index_identity'],
        'candidate_count': 10000, 'all_candidate_identities_masks_and_cache_payloads_verified': True,
        'previously_scored_compact_keys_excluded': True, 'prior_caches_unchanged': True,
        'chunks': chunk_intervals, 'cache': ref(cache_path), 'cache_bytes': cache_path.stat().st_size,
        'independent_full_index_rescore_count': len(independently_scored),
        'independent_full_index_rescores': independently_scored,
        'rescore_selection': 'All top10 by coverage descending/raw ascending;40 SHA256-ranked candidates using prefix positional-audit-2026120202:; maras baseline. Deduplicate overlaps.',
        'batch_best': result['batch_best'], 'best_known': result['best_known'],
        'elapsed_seconds': time.perf_counter() - started,
        'scope': 'All10000 saved scores reconcile with independent mask decoding, chunk identities and retained checksummed cache payloads. Only the explicitly listed subset is independently recomputed with a separate full-index distance scan. Candidate discovery is heuristic; this does not establish global optimality or a new upper bound.'}
    output.write_text(json.dumps(receipt, ensure_ascii=True, indent=2) + '\n', encoding='utf-8')
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--directory', type=Path, default=BASE)
    parser.add_argument('--phase', choices=('generation', 'production'), default='production')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    function = audit_generation if args.phase == 'generation' else audit_production
    result = function(args.directory.resolve(), args.output.resolve())
    print(json.dumps({key: result[key] for key in ('status', 'candidate_count', 'elapsed_seconds')}))
