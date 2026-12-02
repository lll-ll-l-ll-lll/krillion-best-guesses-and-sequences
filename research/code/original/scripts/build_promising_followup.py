"""Propose 10,000 novel no-x/z guesses around previously scored strong inputs.

Actual cached prompt coverage ranks parents. The frozen positional model is a
secondary proposal heuristic. This creates a bounded candidate batch, never
scores guesses, mutates old caches or claims a complete search universe.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import random
import sqlite3
import time

from anchor_score_cache import payload_checksum
from build_positional_candidate_pilot import ALPHABET, ALLOWED, ProposalScorer, TEMPERATURES
from global_deepcut_cache import ROOT, OUTPUT, NATIVE, RULES, MODEL_VERSION, read, sha, utc, validate_guess

DEFAULT = ROOT / 'outputs/global-search-max8/promising-parallel-no-xz-002'
PRIOR_PILOT = ROOT / 'outputs/global-search-max8/positional-candidates-no-xz-001'
SEED = 2026120202


def save(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2) + '\n', encoding='utf-8')


def binding(path):
    p = Path(path).resolve()
    return {'path': str(p), 'sha256': sha(p), 'bytes': p.stat().st_size}


def canonical(core):
    if len(core) not in (7, 8) or (len(core) == 8 and core.endswith('s')):
        return None
    raw = core + 's' if len(core) == 7 else core
    try:
        return raw if validate_guess(raw, 'compact') == (core, 2) else None
    except ValueError:
        return None


def load_prior(paths, metadata):
    expected = {k: metadata[k] for k in ('source_sha256', 'index_identity', 'model_version', 'rules', 'prompt_count')}
    expected.update(engine_sha256=sha(NATIVE), max_raw_length=8)
    keys, payloads, parents, references = set(), {}, {}, []
    for cache_id, path in enumerate(paths):
        path = Path(path).resolve(); reference = binding(path)
        db = sqlite3.connect(path.as_uri() + '?mode=ro', uri=True); db.row_factory = sqlite3.Row
        try:
            db.execute('PRAGMA query_only=ON')
            contents = {r['key']: json.loads(r['value']) for r in db.execute('SELECT * FROM metadata')}
            identity = contents.get('score_identity', contents)
            assert all(identity[k] == value for k, value in expected.items()), 'Prior cache score identity differs'
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            table = 'queries' if 'queries' in tables else 'scores'
            total_rows = db.execute('SELECT count(*) FROM ' + table).fetchone()[0]
            scanned = 0
            for row in db.execute('SELECT * FROM ' + table + ' WHERE budget=2'):
                scanned += 1
                core, budget = row['core'], row['budget']; mask = bytes(row['mask'])
                assert len(mask) == 125 and int.from_bytes(mask, 'little').bit_length() <= 993
                score = int.from_bytes(mask, 'little').bit_count()
                assert (row['matched_target_count'] == 0) == (score == 0)
                if table == 'queries':
                    assert validate_guess(row['raw'], row['profile']) == (core, budget)
                    assert row['coverage_count'] == score
                else:
                    assert bytes(row['checksum']) == payload_checksum(core, budget, mask,
                        row['matched_target_count'], row['compute_seconds'], row['native_seconds'])
                key = (core, budget); keys.add(key)
                payload = (mask, row['matched_target_count'])
                assert key not in payloads or payloads[key] == payload, 'Conflicting cached scores for the same core/budget'
                payloads[key] = payload
                raw = canonical(core)
                if raw is None or sum(c not in ALLOWED for c in core) > 2 or score == 0:
                    continue
                provenance = {'cache_id': cache_id, 'table': table,
                              'raw': row['raw'] if table == 'queries' else None,
                              'profile': row['profile'] if table == 'queries' else None}
                if key in parents:
                    assert parents[key]['mask_hex'] == mask.hex(), 'Conflicting cached scores for the same core/budget'
                    assert parents[key]['matched_target_count'] == row['matched_target_count']
                    parents[key]['cache_sources'].append(provenance)
                else:
                    parents[key] = {'core': core, 'core_length': len(core), 'raw': raw, 'budget': 2,
                        'coverage_count': score, 'matched_target_count': row['matched_target_count'],
                        'mask_hex': mask.hex(), 'prompt_ids': [q for q in range(993) if (int.from_bytes(mask, 'little') >> q) & 1],
                        'cache_sources': [provenance]}
        finally:
            db.close()
        assert sha(path) == reference['sha256'], 'Prior cache changed during read'
        references.append({**reference, 'cache_id': cache_id, 'table': table,
                           'total_rows': total_rows, 'budget2_rows_read': scanned})
    return keys, list(parents.values()), references


def diverse_parents(rows, limit, prefix_caps=(8, 16, None)):
    ranked = sorted(rows, key=lambda p: (-p['coverage_count'], p['core']))
    chosen, used, counts, stages = [], set(), Counter(), []
    for cap in prefix_caps:
        before = len(chosen)
        for parent in ranked:
            core = parent['core']
            if core in used or (cap is not None and counts[core[:2]] >= cap):
                continue
            chosen.append(parent); used.add(core); counts[core[:2]] += 1
            if len(chosen) == min(limit, len(ranked)):
                break
        stages.append({'two_letter_prefix_cap': cap, 'added': len(chosen) - before})
        if len(chosen) == min(limit, len(ranked)):
            break
    return chosen, stages


def apply_mutation(core, edits):
    for edit in edits:
        p = edit['position']; op = edit['operation']
        if op == 'substitute':
            assert core[p] == edit['before'] and edit['after'] != edit['before']
            core = core[:p] + edit['after'] + core[p + 1:]
        elif op == 'swap':
            assert core[p:p + 2] == edit['before'] and edit['after'] == edit['before'][::-1]
            assert len(edit['before']) == 2 and edit['before'][0] != edit['before'][1]
            core = core[:p] + edit['after'] + core[p + 2:]
        elif op == 'insert':
            assert 0 <= p <= len(core)
            core = core[:p] + edit['after'] + core[p:]
        elif op == 'delete':
            assert core[p] == edit['before']
            core = core[:p] + core[p + 1:]
        else:
            raise ValueError('Unknown edit operation')
    return core


def one_edit_neighbors(core, wanted):
    if len(core) == wanted:
        for p, old in enumerate(core):
            for c in ALPHABET:
                if c != old:
                    yield core[:p] + c + core[p + 1:], 'one_substitution', [dict(operation='substitute', position=p, before=old, after=c)]
        for p in range(len(core) - 1):
            pair = core[p:p + 2]
            if pair[0] != pair[1]:
                yield core[:p] + pair[::-1] + core[p + 2:], 'adjacent_swap', [dict(operation='swap', position=p, before=pair, after=pair[::-1])]
    elif len(core) == wanted + 1:
        for p, c in enumerate(core):
            yield core[:p] + core[p + 1:], 'cross_length_deletion', [dict(operation='delete', position=p, before=c)]
    elif len(core) == wanted - 1:
        for p in range(len(core) + 1):
            for c in ALPHABET:
                yield core[:p] + c + core[p:], 'cross_length_insertion', [dict(operation='insert', position=p, after=c)]


def selection(pool, count):
    ranked = sorted(pool.values(), key=lambda r: (-r['parent_coverage'], -r['heuristic_score'], r['core']))
    selected, used, parents, prefixes, stages = [], set(), Counter(), Counter(), []
    basic_parent = 250 if count >= 8000 else 100
    basic_prefix = 200 if count >= 8000 else 80
    for parent_cap, prefix_cap in ((basic_parent, basic_prefix), (2 * basic_parent, 2 * basic_prefix),
                                   (4 * basic_parent, 4 * basic_prefix), (None, None)):
        before = len(selected)
        for row in ranked:
            core, parent = row['core'], row['parent_id']
            if core in used:
                continue
            if parent_cap is not None and parents[parent] >= parent_cap:
                continue
            if prefix_cap is not None and prefixes[core[:2]] >= prefix_cap:
                continue
            selected.append(row); used.add(core); parents[parent] += 1; prefixes[core[:2]] += 1
            if len(selected) == count:
                break
        stages.append({'per_parent_cap': parent_cap, 'per_two_letter_prefix_cap': prefix_cap,
                       'added': len(selected) - before})
        if len(selected) == count:
            break
    selected.sort(key=lambda r: (-r['parent_coverage'], -r['heuristic_score'], r['core']))
    return selected, stages


def propose_length(length, count, parents, models, prior, seed, *, two_edit_draws=1600,
                   pool_limit=120000, fallback_draws=60000):
    began = time.perf_counter(); rng = random.Random(seed); scorer = ProposalScorer(models[length])
    pool, stats = {}, Counter()
    parent_by_id = {p['parent_id']: p for p in parents}
    def add(core, parent, method, mutation, extra=None):
        stats['proposal_occurrences'] += 1
        if canonical(core) is None or len(core) != length or not set(core) <= ALLOWED:
            stats['invalid_final_candidates'] += 1; return
        if (core, 2) in prior:
            stats['prior_key_rejections'] += 1; return
        if parent is not None:
            assert apply_mutation(parent['core'], mutation) == core
        parent_id = parent['parent_id'] if parent else None
        coverage = parent['coverage_count'] if parent else -1
        if core in pool:
            stats['duplicate_pool_proposals'] += 1
            old = pool[core]
            old['observed_parent_ids'].add(parent_id)
            old['proposal_methods'].add(method)
            # strongest observed producing parent; equal coverage uses parent ID
            old_rank = (-old['parent_coverage'], old['parent_id'] if old['parent_id'] is not None else 10**9)
            new_rank = (-coverage, parent_id if parent_id is not None else 10**9)
            if new_rank < old_rank:
                old.update(parent_id=parent_id, parent_core=parent['core'], parent_coverage=coverage,
                           proposal_method=method, mutation=mutation, proposal_details=extra or {})
            return
        if len(pool) >= pool_limit:
            stats['pool_capacity_rejections'] += 1; return
        feature, parts = scorer.evaluate(core)
        pool[core] = {'core': core, 'parent_id': parent_id, 'parent_core': parent['core'] if parent else None,
            'parent_coverage': coverage, 'proposal_method': method, 'proposal_methods': {method},
            'observed_parent_ids': {parent_id}, 'mutation': mutation, 'proposal_details': extra or {},
            'heuristic_score': feature, 'heuristic_components': parts}
    for parent in parents:
        for core, method, edits in one_edit_neighbors(parent['core'], length):
            add(core, parent, method, edits)
    two_parents, _ = diverse_parents([p for p in parents if p['core_length'] == length],
                                    24 if length == 7 else 16, (2, 4, None))
    for parent in two_parents:
        for draw in range(two_edit_draws):
            i, j = sorted(rng.sample(range(length), 2))
            edits = [dict(operation='substitute', position=p, before=parent['core'][p],
                          after=rng.choice([c for c in ALPHABET if c != parent['core'][p]])) for p in (i, j)]
            add(apply_mutation(parent['core'], edits), parent, 'two_substitutions', edits, {'draw_index': draw})
    if len(pool) < count:
        for draw in range(fallback_draws):
            temperature = TEMPERATURES[draw % len(TEMPERATURES)]
            prefix = ALPHABET[(draw // 4) % len(ALPHABET)] if draw % 4 == 0 else ''
            while len(prefix) < length:
                prefix += scorer.draw(prefix, temperature, rng)
            add(prefix, None, 'fresh_conditional_fallback', [], {'draw_index': draw, 'temperature': temperature})
            stats['fallback_draws'] += 1
            if len(pool) >= max(count * 2, count + 1000):
                break
    chosen, stages = selection(pool, count)
    if len(chosen) != count:
        raise RuntimeError(f'Bounded novel pool has only {len(chosen)} length-{length} candidates')
    for rank, row in enumerate(chosen):
        row['proposal_methods'] = sorted(row['proposal_methods'])
        row['observed_parent_ids'] = sorted(row['observed_parent_ids'], key=lambda x: (x is None, x or 0))
        if row['parent_id'] is not None:
            assert row['parent_coverage'] == max(parent_by_id[p]['coverage_count'] for p in row['observed_parent_ids'] if p is not None)
        row.update(raw=canonical(row['core']), core_length=length, budget=2, selection_rank_within_length=rank)
    return chosen, {'core_length': length, 'selected': len(chosen), 'seed': seed,
        'unique_novel_pool': len(pool), 'two_edit_parent_ids': [p['parent_id'] for p in two_parents],
        'two_edit_draws_per_parent': two_edit_draws, 'selection_cap_stages': stages,
        'selected_method_counts': dict(Counter(r['proposal_method'] for r in chosen)),
        'distinct_selected_parent_ids': len({r['parent_id'] for r in chosen}),
        'distinct_selected_two_letter_prefixes': len({r['core'][:2] for r in chosen}),
        **dict(stats), 'elapsed_seconds': time.perf_counter() - began}


def build(output=DEFAULT, seed=SEED):
    began = time.perf_counter(); output = Path(output).resolve()
    if (output / 'generation.json').exists() or (output / 'candidates.jsonl').exists():
        raise FileExistsError('Choose a fresh candidate-generation destination')
    output.mkdir(parents=True, exist_ok=True)
    metadata = read(OUTPUT / 'index/metadata.json')
    assert metadata['rules'] == RULES and metadata['model_version'] == MODEL_VERSION and metadata['prompt_count'] == 993
    for name, info in metadata['files'].items():
        assert sha(OUTPUT / 'index' / name) == info['sha256']
    prior_paths = [OUTPUT / 'coverage-cache.sqlite', ROOT / 'outputs/global-search-max8/anchor-filtered-no-xz-001/scores.sqlite',
                   PRIOR_PILOT / 'scores.sqlite']
    prior, available, cache_refs = load_prior(prior_paths, metadata)
    feature_path = PRIOR_PILOT / 'feature-model.json'; feature = read(feature_path)
    old_generation = read(PRIOR_PILOT / 'generation.json')
    assert sha(feature_path) == old_generation['bindings']['feature_model']['sha256']
    assert sha(Path(__file__).with_name('build_positional_candidate_pilot.py')) == old_generation['bindings']['implementation']['sha256']
    for key in ('source_sha256', 'index_identity', 'model_version'):
        assert feature[key] == metadata[key]
    models = {d['core_length']: d for d in feature['domains']}
    parents, parent_stages = [], []
    for length, limit in ((7, 192), (8, 96)):
        selected, stages = diverse_parents([p for p in available if p['core_length'] == length], limit)
        parents.extend(selected); parent_stages.append({'core_length': length, 'requested': limit,
                                                       'selected': len(selected), 'stages': stages})
    parents.sort(key=lambda p: (-p['coverage_count'], p['core']))
    for i, parent in enumerate(parents):
        parent['parent_id'] = i
    save(output / 'prior-evaluated-keys.json', {'budget': 2, 'keys': sorted(core for core, _ in prior),
        'sources': cache_refs, 'scope': 'All existing budget2 normalized-core keys across every profile in the three pinned caches.'})
    save(output / 'selected-parent-receipts.json', {'parents': parents, 'cache_bindings': cache_refs,
        'selection_stages': parent_stages,
        'eligibility': 'Canonical compact core length7/8 at radius2; at most2 characters outside final24-letter alphabet; positive cached coverage. Parents may contain x/z but final proposals may not.',
        'ranking': 'Actual cached full prompt coverage descending, then core lexicographically; selected with two-letter-prefix caps8,16,unlimited.'})
    candidates, domains = [], []
    for length, count in ((7, 8000), (8, 2000)):
        rows, statistics = propose_length(length, count, parents, models, prior, seed + length)
        domains.append(statistics)
        for row in rows:
            row['candidate_id'] = len(candidates); candidates.append(row)
    assert len(candidates) == 10000 and len({(r['core'], 2) for r in candidates}) == 10000
    assert all((r['core'], 2) not in prior and validate_guess(r['raw'], 'compact') == (r['core'], 2) for r in candidates)
    candidate_path = output / 'candidates.jsonl'
    candidate_path.write_text(''.join(json.dumps(row, ensure_ascii=True, sort_keys=True) + '\n' for row in candidates), encoding='utf-8')
    for ref in cache_refs:
        assert sha(ref['path']) == ref['sha256'], 'Prior cache changed during generation'
    config = {'proposal_alphabet': ALPHABET, 'proposal_alphabet_size': 24, 'selected_per_length': {'7': 8000, '8': 2000},
        'quota_reason': 'The preceding10k positional pilot had a much stronger observed length7+s batch than length8; retain2000 length8 proposals for diversity.',
        'parent_ranking': 'Verified cached full prompt coverage first; core spelling resolves parent ties.',
        'candidate_ranking': 'Strongest observed producing-parent coverage descending, frozen positional heuristic score descending, then core spelling. Parent/prefix diversity caps are applied before final sorting.',
        'parent_provenance_retention': 'Keep strongest observed producing parent in the bounded pool; ties by parent_id. Keep first edit trace for an equal parent, and record all observed producing-parent IDs.',
        'parent_limits': {'7': 192, '8': 96}, 'parent_prefix_caps': [8, 16, None],
        'one_edit_families': ['same-length substitution', 'unequal adjacent swap', 'cross-length insertion', 'cross-length deletion'],
        'two_edit_family': '1600 seeded distinct-position two-substitution draws per selected parent;24 parents atL7,16 atL8 with prefix caps2,4,unlimited.',
        'pool_limit_per_length': 120000, 'conditional_fallback_limit': 60000,
        'fallback_rule': 'Only if novel pool has fewer than the requested quota; mark no parent and rank below all parent-derived candidates.',
        'feature_role': 'Frozen prior ProposalScorer is secondary heuristic only; not candidate coverage or probability.',
        'target_bank_filtering': 'None. This builder proposes inputs only; all original targets and normalization/scoring rules remain unchanged.',
        'novelty': 'Exclude all(core,budget2) keys in the pinned caches regardless of original query profile.',
        'scope': 'Bounded heuristic24-ASCII-letter candidate discovery; not exhaustive over the full no-x/z domain.'}
    result = {'format': 'promising-followup-generation-v1', 'status': 'generated_not_scored', 'created_utc': utc(),
        **{k: metadata[k] for k in ('source_sha256', 'index_identity', 'model_version', 'rules', 'prompt_count')},
        'profile': 'compact_without_x_or_z', 'raw_character_cap': 8, 'seed': seed,
        'candidate_count': len(candidates), 'candidates_path': str(candidate_path), 'candidates_sha256': sha(candidate_path),
        'config': config, 'domains': domains, 'prior_budget2_keys': len(prior), 'available_parent_keys': len(available),
        'selected_parent_count': len(parents), 'prior_cache_bindings': cache_refs,
        'sourcebindings': {'index_metadata': binding(OUTPUT / 'index/metadata.json'),
            'targets': binding(OUTPUT / 'index/targets.bin'), 'memberships': binding(OUTPUT / 'index/memberships.bin'),
            'questions': binding(OUTPUT / 'index/questions.json')},
        'bindings': {'implementation': binding(__file__), 'feature_scorer_implementation': binding(Path(__file__).with_name('build_positional_candidate_pilot.py')),
            'feature_model': binding(feature_path), 'source_generation_receipt': binding(PRIOR_PILOT / 'generation.json'),
            'selected_parent_receipts': binding(output / 'selected-parent-receipts.json'),
            'prior_evaluated_keys': binding(output / 'prior-evaluated-keys.json'),
            'cache_validation_implementation': binding(Path(__file__).with_name('anchor_score_cache.py')),
            'scorer': binding(NATIVE)},
        'selected_parent_receipts': binding(output / 'selected-parent-receipts.json'),
        'scored_candidates': 0, 'existing_caches_modified': False, 'generated_variant_archive': False,
        'elapsed_seconds': time.perf_counter() - began}
    save(output / 'generation.json', result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=DEFAULT)
    parser.add_argument('--seed', type=int, default=SEED)
    args = parser.parse_args(); result = build(args.output, args.seed)
    print(json.dumps({k: result[k] for k in ('status', 'candidate_count', 'candidates_sha256', 'prior_budget2_keys', 'selected_parent_count', 'elapsed_seconds')}))
