"""Independent parent-cache, novelty and edit-lineage audit of the follow-up."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import importlib
import json
import math
from pathlib import Path
import re
import struct
import time

from rapidfuzz.distance import DamerauLevenshtein
from audit_positional_candidate_pilot import (ROOT, ALPHABET, checked, read, sha, ref,
                                             read_db, jsonl, independent_heuristic)

BASE = ROOT / 'outputs/global-search-max8/promising-parallel-no-xz-002'


def normalize(raw):
    assert 1 <= len(raw) <= 8
    value = re.sub(r'^the\s+', '', raw.strip().lower(), count=1)
    value = ''.join(c for c in value if not c.isspace())
    return (value[:-1] if value.endswith('s') else value), (0 if len(raw) <= 4 else 1 if len(raw) <= 7 else 2)


def canonical(core):
    if len(core) not in (7, 8): return None
    raw = core+'s' if len(core) == 7 else core
    return raw if raw == raw.lower() and not any(c.isspace() for c in raw) and normalize(raw) == (core, 2) else None


def candidates_checked(rows):
    assert len(rows) == 10000 and Counter(r['core_length'] for r in rows) == {7: 8000, 8: 2000}
    keys = set()
    for i, row in enumerate(rows):
        assert row['candidate_id'] == i and row['budget'] == 2
        assert row['core_length'] == len(row['core']) and row['raw'] == canonical(row['core'])
        assert len(row['raw']) == 8 and set(row['raw']) <= ALPHABET
        assert (row['core'], 2) not in keys; keys.add((row['core'], 2))
        assert math.isfinite(row['heuristic_score'])
    return keys


def choose_parents(rows, count):
    chosen, seen, prefixes = [], set(), Counter()
    ranked = sorted(rows, key=lambda r: (-r['coverage_count'], r['core']))
    for cap in (8, 16, None):
        for row in ranked:
            core = row['core']
            if core in seen or (cap is not None and prefixes[core[:2]] >= cap): continue
            chosen.append(row); seen.add(core); prefixes[core[:2]] += 1
            if len(chosen) == min(count, len(ranked)): return chosen
    return chosen


def apply_edits(parent, edits):
    value = parent
    for edit in edits:
        p = edit['position']; operation = edit['operation']
        assert type(p) is int and p >= 0
        if operation == 'substitute':
            assert p < len(value) and value[p] == edit['before']
            assert len(edit['after']) == 1 and edit['after'] in ALPHABET and edit['after'] != edit['before']
            value = value[:p]+edit['after']+value[p+1:]
        elif operation == 'swap':
            assert p+1 < len(value) and value[p:p+2] == edit['before']
            assert edit['before'][0] != edit['before'][1] and edit['after'] == edit['before'][::-1]
            value = value[:p]+edit['after']+value[p+2:]
        elif operation == 'insert':
            assert p <= len(value) and len(edit['after']) == 1 and edit['after'] in ALPHABET
            value = value[:p]+edit['after']+value[p:]
        elif operation == 'delete':
            assert p < len(value) and value[p] == edit['before']
            value = value[:p]+value[p+1:]
        else: raise AssertionError(operation)
    return value


def audit(folder, output):
    started = time.perf_counter(); assert not output.exists()
    generation_path = folder/'generation.json'; generation = read(generation_path)
    candidate_path = folder/'candidates.jsonl'; candidates = jsonl(candidate_path); keys = candidates_checked(candidates)
    assert generation['candidate_count'] == 10000 and generation['candidates_sha256'] == sha(candidate_path)
    assert generation['profile'] == 'compact_without_x_or_z' and generation['raw_character_cap'] == 8
    assert generation['scored_candidates'] == 0 and generation['existing_caches_modified'] is False
    for item in generation['bindings'].values(): checked(item)
    for item in generation['sourcebindings'].values(): checked(item)
    metadata = read(checked(generation['sourcebindings']['index_metadata']))
    identity = {k: metadata[k] for k in ('source_sha256', 'index_identity', 'model_version', 'rules', 'prompt_count')}
    assert all(generation[k] == v for k, v in identity.items()) and metadata['prompt_count'] == 993
    identity.update(engine_sha256=generation['bindings']['scorer']['sha256'], max_raw_length=8)
    for name, key in (('targets.bin', 'targets'), ('memberships.bin', 'memberships'), ('questions.json', 'questions')):
        assert generation['sourcebindings'][key]['sha256'] == metadata['files'][name]['sha256']
    payloads, available = {}, {}
    for cache_id, binding in enumerate(generation['prior_cache_bindings']):
        path = checked(binding); db = read_db(path)
        saved_identity = {r['key']: json.loads(r['value']) for r in db.execute('SELECT * FROM metadata')}
        saved_identity = saved_identity.get('score_identity', saved_identity)
        assert all(saved_identity[k] == v for k, v in identity.items())
        table = binding['table']; assert table in ('queries', 'scores') and binding['cache_id'] == cache_id
        assert db.execute('SELECT count(*) FROM '+table).fetchone()[0] == binding['total_rows']
        scanned = 0
        for row in db.execute('SELECT * FROM '+table+' WHERE budget=2'):
            scanned += 1; core = row['core']; mask_bytes = bytes(row['mask'])
            assert len(mask_bytes) == 125
            mask = int.from_bytes(mask_bytes, 'little'); assert mask.bit_length() <= 993
            coverage = mask.bit_count(); matched = row['matched_target_count']
            assert type(matched) is int and matched >= 0 and (matched == 0) == (coverage == 0)
            if table == 'queries':
                assert normalize(row['raw']) == (core, 2) and row['coverage_count'] == coverage
                if row['profile'] == 'compact':
                    assert row['raw'] == row['raw'].lower() and not any(c.isspace() for c in row['raw'])
                else: assert row['profile'] == 'ideal_normalization'
            else:
                encoded = core.encode(); payload = struct.pack('<II', len(encoded), 2)+encoded+mask_bytes
                payload += struct.pack('<Qdd', matched, row['compute_seconds'], row['native_seconds'])
                assert hashlib.sha256(payload).digest() == bytes(row['checksum'])
            key = core, 2; content = mask_bytes, matched
            assert key not in payloads or payloads[key] == content; payloads[key] = content
            raw = canonical(core)
            if raw is None or coverage == 0 or sum(c not in ALPHABET for c in core) > 2: continue
            source = {'cache_id': cache_id, 'table': table,
                      'raw': row['raw'] if table == 'queries' else None,
                      'profile': row['profile'] if table == 'queries' else None}
            if key not in available:
                available[key] = {'core': core, 'core_length': len(core), 'raw': raw, 'budget': 2,
                    'coverage_count': coverage, 'matched_target_count': matched, 'mask_hex': mask_bytes.hex(),
                    'prompt_ids': [q for q in range(993) if mask >> q & 1], 'cache_sources': []}
            available[key]['cache_sources'].append(source)
        assert scanned == binding['budget2_rows_read']; db.close()
    assert len(payloads) == generation['prior_budget2_keys'] and len(available) == generation['available_parent_keys']
    assert not set(payloads).intersection(keys)
    prior = read(checked(generation['bindings']['prior_evaluated_keys']))
    assert prior['keys'] == sorted(core for core, _ in payloads) and prior['budget'] == 2
    selected = []
    for length, count in ((7, 192), (8, 96)):
        selected.extend(choose_parents([r for r in available.values() if r['core_length'] == length], count))
    selected.sort(key=lambda r: (-r['coverage_count'], r['core']))
    for i, row in enumerate(selected): row['parent_id'] = i
    parent_doc = read(checked(generation['bindings']['selected_parent_receipts']))
    assert parent_doc['cache_bindings'] == generation['prior_cache_bindings']
    assert selected == parent_doc['parents'] and len(selected) == generation['selected_parent_count'] == 288
    parents = {r['parent_id']: r for r in selected}
    feature_path = checked(generation['bindings']['feature_model']); feature = read(feature_path)
    old_generation = read(checked(generation['bindings']['source_generation_receipt']))
    assert old_generation['bindings']['feature_model']['sha256'] == sha(feature_path)
    old_audit_path = feature_path.parent/'validation/generation-independent.json'; old_audit = read(old_audit_path)
    assert old_audit['status'] == 'passed' and old_audit['generation_sha256'] == generation['bindings']['source_generation_receipt']['sha256']
    assert old_audit['feature_model']['sha256'] == sha(feature_path)
    models = {r['core_length']: r for r in feature['domains']}
    methods = Counter(); observed_links = 0
    for candidate in candidates:
        method = candidate['proposal_method']; methods[method] += 1
        assert candidate['parent_id'] is not None, 'This frozen batch is reported to use no fallback'
        parent = parents[candidate['parent_id']]
        assert candidate['parent_core'] == parent['core'] and candidate['parent_coverage'] == parent['coverage_count']
        edits = candidate['mutation']; assert 1 <= len(edits) <= 2 and apply_edits(parent['core'], edits) == candidate['core']
        expected_ops = {'one_substitution': ['substitute'], 'adjacent_swap': ['swap'],
            'cross_length_insertion': ['insert'], 'cross_length_deletion': ['delete'],
            'two_substitutions': ['substitute', 'substitute']}[method]
        assert [e['operation'] for e in edits] == expected_ops
        if len(edits) == 2: assert edits[0]['position'] < edits[1]['position']
        observed = candidate['observed_parent_ids']; assert observed == sorted(set(observed))
        assert candidate['parent_id'] == min(observed, key=lambda p: (-parents[p]['coverage_count'], p))
        for parent_id in observed:
            assert 1 <= DamerauLevenshtein.distance(parents[parent_id]['core'], candidate['core']) <= 2
            observed_links += 1
        value, parts = independent_heuristic(models[candidate['core_length']], candidate['core'])
        assert math.isclose(value, candidate['heuristic_score'], rel_tol=1e-12, abs_tol=1e-12)
        assert all(math.isclose(v, candidate['heuristic_components'][k], rel_tol=1e-12, abs_tol=1e-12) for k, v in parts.items())
    builder = importlib.import_module('build_promising_followup'); replay = []
    for length, count in ((7, 8000), (8, 2000)):
        actual, stats = builder.propose_length(length, count, selected, models, set(payloads), generation['seed']+length)
        expected = [r for r in candidates if r['core_length'] == length]
        assert actual == [{k: v for k, v in r.items() if k != 'candidate_id'} for r in expected]
        saved = next(r for r in generation['domains'] if r['core_length'] == length)
        assert {k: v for k, v in stats.items() if k != 'elapsed_seconds'} == {k: v for k, v in saved.items() if k != 'elapsed_seconds'}
        replay.append({'core_length': length, 'candidates': count, 'elapsed_seconds': stats['elapsed_seconds']})
    assert sha(Path(builder.__file__)) == generation['bindings']['implementation']['sha256']
    for item in generation['prior_cache_bindings']: checked(item)
    tests_path = folder/'validation/generation-tests.json'; tests = read(tests_path); assert tests['status'] == 'passed'
    receipt = {'status': 'passed', 'created_utc': datetime.now(timezone.utc).isoformat(),
        'implementation': ref(__file__), 'independent_feature_formula': ref(ROOT/'scripts/audit_positional_candidate_pilot.py'),
        'generation_sha256': sha(generation_path), 'candidates_sha256': sha(candidate_path),
        'generation_tests': ref(tests_path), 'reused_feature_audit': ref(old_audit_path),
        'source_sha256': generation['source_sha256'], 'index_identity': generation['index_identity'],
        'candidate_count': 10000, 'core_length_counts': {'7': 8000, '8': 2000},
        'prior_budget2_keys_checked': len(payloads), 'selected_parents_independently_reconstructed': len(selected),
        'all_candidate_edits_and_actual_parent_coverages_verified': True, 'observed_parent_links_checked': observed_links,
        'proposal_method_counts': dict(methods), 'fallback_candidates': 0,
        'deterministic_proposal_replays': replay, 'elapsed_seconds': time.perf_counter()-started,
        'scope': 'Independently decoded all prior budget2 cache payloads, reconciled duplicate identities, reconstructed parent selection and verified every saved edit trace, novelty and heuristic score. Same-code bounded proposal replay exactly confirms retained strongest-parent provenance and selection; it is not a second independent proposal algorithm. Parent scores are checked against previously audited caches, not newly full-index rescored here. This is heuristic discovery, not a proof of optimality.'}
    output.write_text(json.dumps(receipt, ensure_ascii=True, indent=2)+'\n', encoding='utf-8')
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--directory', type=Path, default=BASE)
    parser.add_argument('--output', type=Path, required=True); args = parser.parse_args()
    result = audit(args.directory.resolve(), args.output.resolve())
    print(json.dumps({k: result[k] for k in ('status', 'candidate_count', 'elapsed_seconds')}))
