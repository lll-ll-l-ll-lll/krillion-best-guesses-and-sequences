"""Bounded, reproducible positional/co-occurrence guess proposals; no scoring.

All eligible original targets contribute prompt-balanced mass. Generation uses
24 ASCII letters, excluding x/z, and does not exhaust the broader no-x/z domain.
Shift smoothing and proposal scores are heuristics, not valid edit alignments,
coverage estimates, or certificates. Existing caches are opened read-only.
"""
from __future__ import annotations

import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
import hashlib
import json
import math
from pathlib import Path
import random
import sqlite3
import string
import struct
import time

from global_deepcut_cache import ROOT, OUTPUT, RULES, MODEL_VERSION, read, sha, utc, validate_guess

DEFAULT = ROOT / 'outputs/global-search-max8/positional-candidates-no-xz-001'
ALPHABET = ''.join(c for c in string.ascii_lowercase if c not in 'xz')
ALLOWED = frozenset(ALPHABET)
SHIFT_KERNEL = {-2: 1, -1: 2, 0: 3, 1: 2, 2: 1}
FEATURE_WEIGHTS = {'position': 1.0, 'bigram': 0.6, 'trigram': 0.8, 'cv_bigram': 0.15}
POSITION_PSEUDOCOUNT = 0.01
BACKOFF_STRENGTH = 0.2
TEMPERATURES = (0.7, 1.0, 1.3, 1.7)
SEED = 2026120201


def save(path, value):
    Path(path).write_text(json.dumps(value, ensure_ascii=True, sort_keys=True, indent=2) + '\n', encoding='utf-8')


def binding(path):
    path = Path(path).resolve()
    return {'path': str(path), 'sha256': sha(path), 'bytes': path.stat().st_size}


def cv(c):
    return 'V' if c in 'aeiou' else 'C' if c in string.ascii_lowercase else 'O'


def iter_index(index):
    with (Path(index) / 'targets.bin').open('rb') as tf, (Path(index) / 'memberships.bin').open('rb') as mf:
        assert tf.read(8) == b'KRDCI001' and mf.read(8) == b'KRDCP001'
        count, = struct.unpack('<I', tf.read(4))
        member_count, prompt_count = struct.unpack('<II', mf.read(8))
        assert count == member_count
        for _ in range(count):
            size, = struct.unpack('<H', tf.read(2)); raw = tf.read(size)
            n, = struct.unpack('<H', mf.read(2)); data = mf.read(2*n)
            assert len(raw) == size and len(data) == n*2
            target = raw.decode('utf-8'); qids = struct.unpack('<'+'H'*n, data)
            assert qids == tuple(sorted(set(qids))) and all(q < prompt_count for q in qids)
            yield target, qids
        assert not tf.read(1) and not mf.read(1)


def smooth_counts(base, other, length, order):
    output = [defaultdict(float) for _ in range(length-order+1)]
    outside = [0.0] * len(output)
    for source_position, counts in enumerate(base):
        eligible = [(source_position + shift, mass) for shift, mass in SHIFT_KERNEL.items()
                    if 0 <= source_position + shift < len(output)]
        assert eligible
        denominator = sum(mass for _, mass in eligible)
        for p, mass in eligible:
            factor = mass / denominator
            for gram, weight in counts.items():
                output[p][gram] += weight * factor
            outside[p] += other[source_position] * factor
    return [dict(sorted(row.items())) for row in output], outside


def build_models(records_factory, lengths=(7, 8), prompt_count=993):
    """Two passes over a fresh iterable; supports small explicit fixture banks."""
    counts = {length: [0] * prompt_count for length in lengths}
    eligible_targets = Counter(); histograms = {length: Counter() for length in lengths}
    source_records = 0
    for target, qids in records_factory():
        source_records += 1
        for length in lengths:
            if abs(len(target)-length) <= 2:
                eligible_targets[length] += 1; histograms[length][len(target)] += 1
                for qid in qids:
                    assert 0 <= qid < prompt_count
                    counts[length][qid] += 1
    accumulators = {}
    for length in lengths:
        accumulators[length] = {
            'base': {k: [defaultdict(float) for _ in range(length+3-k)] for k in (1, 2, 3)},
            'other': {k: [0.0] * (length+3-k) for k in (1, 2, 3)},
            'cv_base': [defaultdict(float) for _ in range(length+1)],
            'weight_sum': 0.0,
        }
    scanned = 0
    for target, qids in records_factory():
        scanned += 1; n = len(target)
        if not any(abs(n-length) <= 2 for length in lengths):
            continue
        allowed = [c in ALLOWED for c in target]
        classes = ''.join(cv(c) for c in target)
        for length in lengths:
            if abs(n-length) > 2:
                continue
            a = accumulators[length]
            weight = sum(1.0/counts[length][q] for q in qids)
            a['weight_sum'] += weight
            for k in (1, 2, 3):
                contribution = weight/(n-k+1)
                for i in range(n-k+1):
                    gram = target[i:i+k]
                    if k == 1 or all(allowed[i:i+k]):
                        a['base'][k][i][gram] += contribution
                    else:
                        a['other'][k][i] += contribution
                    if k == 2:
                        a['cv_base'][i][classes[i:i+2]] += contribution
    assert scanned == source_records
    models = {}
    for length in lengths:
        a = accumulators[length]
        position, position_other = smooth_counts(a['base'][1], a['other'][1], length, 1)
        bigram, bigram_other = smooth_counts(a['base'][2], a['other'][2], length, 2)
        trigram, trigram_other = smooth_counts(a['base'][3], a['other'][3], length, 3)
        cv_bigram, cv_other = smooth_counts(a['cv_base'], [0.0]*(length+1), length, 2)
        nonempty = sum(n > 0 for n in counts[length])
        assert math.isclose(a['weight_sum'], nonempty, rel_tol=1e-9, abs_tol=1e-8)
        masses = {name: sum(sum(row.values()) for row in rows)+sum(other)
                  for name, rows, other in [('position', position, position_other),
                    ('bigram', bigram, bigram_other), ('trigram', trigram, trigram_other),
                    ('cv_bigram', cv_bigram, cv_other)]}
        assert all(math.isclose(mass, nonempty, rel_tol=1e-9, abs_tol=1e-8) for mass in masses.values())
        models[length] = {'core_length': length, 'eligible_target_lengths': [length-2, length+2],
            'eligible_target_count': eligible_targets[length], 'eligible_prompt_target_counts': counts[length],
            'eligible_target_length_histogram': dict(sorted(histograms[length].items())),
            'nonempty_eligible_prompts': nonempty, 'weight_sum': a['weight_sum'],
            'source_records_read_per_pass': source_records, 'feature_mass': masses,
            'position_counts': position, 'bigram_counts': bigram, 'bigram_other_mass': bigram_other,
            'trigram_counts': trigram, 'trigram_other_mass': trigram_other,
            'cv_bigram_counts': cv_bigram}
    return models


def build_feature_model(records, core_length, prompt_count):
    records = tuple((target, tuple(qids)) for target, qids in records)
    return build_models(lambda: iter(records), (core_length,), prompt_count)[core_length]


class ProposalScorer:
    def __init__(self, model):
        self.model = model; self.length = model['core_length']
        self.cache = {}; self.sampling_cache = {}
        self.positions = []
        for row in model['position_counts']:
            denominator = sum(row.get(c, 0.0) for c in ALPHABET) + len(ALPHABET)*POSITION_PSEUDOCOUNT
            self.positions.append({c: (row.get(c, 0.0)+POSITION_PSEUDOCOUNT)/denominator for c in ALPHABET})
        self.pair_prefix = [{a: sum(v for gram, v in row.items() if gram[0] == a) for a in ALPHABET}
                            for row in model['bigram_counts']]
        self.triple_prefix = []
        for row in model['trigram_counts']:
            totals = defaultdict(float)
            for gram, value in row.items(): totals[gram[:2]] += value
            self.triple_prefix.append(totals)
        self.cv_prefix = [{a: sum(v for gram, v in row.items() if gram[0] == a) for a in 'VCO'}
                          for row in model['cv_bigram_counts']]

    def next_steps(self, prefix):
        p = len(prefix); key = (p, prefix[-2:])
        if key in self.cache: return self.cache[key]
        assert p < self.length
        choices = []
        for c in ALPHABET:
            if self.length == 8 and p == 7 and c == 's': continue
            pos = self.positions[p][c]; pair = pos; triple = pos
            parts = {'position': math.log(pos), 'bigram': 0.0, 'trigram': 0.0, 'cv_bigram': 0.0}
            if p:
                a = prefix[-1]; row = self.model['bigram_counts'][p-1]
                pair = (row.get(a+c, 0.0)+BACKOFF_STRENGTH*pos)/(self.pair_prefix[p-1][a]+BACKOFF_STRENGTH)
                parts['bigram'] = math.log(pair)
                ac, cc = cv(a), cv(c)
                cv_backoff = sum(self.positions[p][letter] for letter in ALPHABET if cv(letter) == cc)
                cv_prob = (self.model['cv_bigram_counts'][p-1].get(ac+cc, 0.0)+BACKOFF_STRENGTH*cv_backoff)/(self.cv_prefix[p-1][ac]+BACKOFF_STRENGTH)
                parts['cv_bigram'] = math.log(cv_prob)
            if p >= 2:
                ab = prefix[-2:]; row = self.model['trigram_counts'][p-2]
                triple = (row.get(ab+c, 0.0)+BACKOFF_STRENGTH*pair)/(self.triple_prefix[p-2].get(ab, 0.0)+BACKOFF_STRENGTH)
                parts['trigram'] = math.log(triple)
            score = sum(FEATURE_WEIGHTS[name]*value for name, value in parts.items())
            choices.append((c, score, parts))
        result = tuple(choices); self.cache[key] = result; return result

    def evaluate(self, core):
        assert len(core) == self.length and set(core) <= ALLOWED
        assert not (self.length == 8 and core.endswith('s'))
        parts = Counter(); prefix = ''
        for c in core:
            found = next(row for row in self.next_steps(prefix) if row[0] == c)
            parts.update(found[2]); prefix += c
        score = sum(FEATURE_WEIGHTS[k]*v for k, v in parts.items())/self.length
        return score, dict(parts)

    def draw(self, prefix, temperature, rng):
        key = (len(prefix), prefix[-2:], temperature)
        if key not in self.sampling_cache:
            steps = self.next_steps(prefix); maximum = max(row[1] for row in steps)
            cumulative = []; total = 0.0
            for _, score, _ in steps:
                total += math.exp((score-maximum)/temperature); cumulative.append(total)
            self.sampling_cache[key] = (tuple(row[0] for row in steps), cumulative, total)
        letters, cumulative, total = self.sampling_cache[key]
        return letters[min(bisect_left(cumulative, rng.random()*total), len(letters)-1)]


def propose(model, prior_keys, seed, count=5000, *, beam_width=24, sampling_attempts=40000, pool_limit=30000):
    scorer = ProposalScorer(model); length = model['core_length']; rng = random.Random(seed)
    pool = {}; stats = Counter(); started = time.perf_counter()
    def add(core, method, provenance):
        stats['proposal_occurrences'] += 1
        if (core, 2) in prior_keys:
            stats['prior_evaluated_rejections'] += 1; return
        if core in pool:
            stats['within_pool_duplicate_proposals'] += 1
            pool[core]['proposal_methods'].add(method); return
        if len(pool) >= pool_limit:
            stats['pool_capacity_rejections'] += 1; return
        score, parts = scorer.evaluate(core)
        pool[core] = {'core': core, 'heuristic_score': score, 'heuristic_components': parts,
                      'proposal_method': method, 'proposal_methods': {method}, 'first_provenance': provenance}
    # Every permitted first letter receives four high-scoring second-letter
    # conditions; later beams remain coupled by actual same-answer grams.
    starts = []
    for first in ALPHABET:
        first_score = next(s for c, s, _ in scorer.next_steps('') if c == first)
        seconds = sorted(scorer.next_steps(first), key=lambda r: (-r[1], r[0]))[:4]
        starts.extend((first+c, first_score+score) for c, score, _ in seconds)
    for prefix, value in starts:
        beam = [(prefix, value)]
        while len(beam[0][0]) < length:
            expanded = [(text+c, score+step) for text, score in beam for c, step, _ in scorer.next_steps(text)]
            beam = sorted(expanded, key=lambda r: (-r[1], r[0]))[:beam_width]
        for core, _ in beam[:16]:
            add(core, 'conditioned_beam', {'conditioned_prefix': prefix, 'beam_width': beam_width})
    stats['conditioned_prefixes'] = len(starts)
    for draw in range(sampling_attempts):
        temperature = TEMPERATURES[draw % len(TEMPERATURES)]
        # One quarter of draws rotate the first letter to preserve diversity;
        # other draws choose every letter from the conditional model.
        prefix = ALPHABET[(draw//4) % len(ALPHABET)] if draw % 4 == 0 else ''
        while len(prefix) < length:
            prefix += scorer.draw(prefix, temperature, rng)
        add(prefix, 'weighted_sampling', {'draw_index': draw, 'temperature': temperature,
                                         'first_letter_conditioned': draw % 4 == 0})
    ranked = sorted(pool.values(), key=lambda r: (-r['heuristic_score'], r['core']))
    selected = []; selected_keys = set(); prefix_counts = Counter(); cap_stages = []
    for cap in (64, 128, None):
        before = len(selected)
        for row in ranked:
            if row['core'] in selected_keys: continue
            prefix = row['core'][:2]
            if cap is not None and prefix_counts[prefix] >= cap: continue
            selected.append(row); selected_keys.add(row['core']); prefix_counts[prefix] += 1
            if len(selected) == count: break
        cap_stages.append({'per_two_letter_prefix_cap': cap, 'added': len(selected)-before})
        if len(selected) == count: break
    if len(selected) != count:
        raise RuntimeError(f'Bounded proposal pool produced only {len(selected)} novel length-{length} candidates; requested {count}.')
    selected.sort(key=lambda r: (-r['heuristic_score'], r['core']))
    for rank, row in enumerate(selected):
        row['proposal_methods'] = sorted(row['proposal_methods'])
        row.update(raw=row['core']+'s' if length == 7 else row['core'], core_length=length, budget=2,
                   selection_rank_within_length=rank)
        assert validate_guess(row['raw'], 'compact') == (row['core'], 2)
    return selected, {**dict(stats), 'core_length': length, 'seed': seed, 'sampling_attempts': sampling_attempts,
        'unique_novel_proposal_pool': len(pool), 'pool_limit': pool_limit, 'selected': len(selected),
        'selection_cap_stages': cap_stages, 'distinct_selected_two_letter_prefixes': len(prefix_counts),
        'selected_method_counts': dict(Counter(row['proposal_method'] for row in selected)),
        'elapsed_seconds': time.perf_counter()-started}


def read_prior_keys(paths, metadata):
    expected = {k: metadata[k] for k in ('source_sha256', 'index_identity', 'model_version')}
    expected['engine_sha256'] = sha(ROOT/'scripts/global_deepcut_scorer.exe')
    keys = set(); refs = []
    for path in paths:
        path = Path(path).resolve(); before = binding(path)
        with sqlite3.connect(f'file:{path.as_posix()}?mode=ro', uri=True) as db:
            contents = {k: json.loads(v) for k, v in db.execute('SELECT key,value FROM metadata')}
            identity = contents.get('score_identity', contents)
            for key, value in expected.items(): assert identity[key] == value, f'Prior cache identity differs: {key}'
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            table = 'queries' if 'queries' in tables else 'scores'
            current = set(db.execute(f'SELECT DISTINCT core,budget FROM {table} WHERE budget=2'))
            keys.update(current)
        assert sha(path) == before['sha256'], 'Prior cache changed while reading'
        refs.append({**before, 'table': table, 'budget2_keys': len(current)})
    return keys, refs


def build(output=DEFAULT, seed=SEED):
    output = Path(output).resolve()
    if (output/'generation.json').exists() or (output/'candidates.jsonl').exists():
        raise FileExistsError('Candidate generation is immutable; choose a new output directory.')
    output.mkdir(parents=True, exist_ok=True); started = time.perf_counter()
    index = OUTPUT/'index'; metadata = read(index/'metadata.json')
    assert metadata['status'] == 'complete' and metadata['rules'] == RULES and metadata['model_version'] == MODEL_VERSION
    for name, info in metadata['files'].items(): assert sha(index/name) == info['sha256']
    prior_paths = [OUTPUT/'coverage-cache.sqlite', ROOT/'outputs/global-search-max8/anchor-filtered-no-xz-001/scores.sqlite']
    prior, prior_refs = read_prior_keys(prior_paths, metadata)
    save(output/'prior-evaluated-keys.json', {'budget': 2, 'keys': sorted(core for core, _ in prior),
        'sources': prior_refs, 'scope': 'Exact normalized-core/budget2 novelty exclusion across all original query profiles and previous survivor scores.'})
    feature_started = time.perf_counter()
    models = build_models(lambda: iter_index(index), prompt_count=metadata['prompt_count'])
    feature_seconds = time.perf_counter()-feature_started
    config = {'proposal_alphabet': ALPHABET, 'proposal_alphabet_size': len(ALPHABET),
        'alphabet_scope': '24 ASCII letters only, excluding x and z. This is an additional heuristic discovery restriction; full-bank scoring retains all targets and characters.',
        'target_weight': 'For each length L, sum over target prompt memberships q of 1/N(q,L), where N is the number of distinct eligible whole normalized targets in prompt q.',
        'eligible_lengths': 'L-2 through L+2; all targets retained regardless of characters.',
        'gram_mass': 'For order k, each contiguous SAME-TARGET gram gets target_weight/(target_length-k+1).',
        'shift_kernel': SHIFT_KERNEL,
        'shift_definition': 'For source gram start i, shift to each valid candidate start i+delta, delta=-2..2; normalize kernel weights over valid starts per source occurrence. Heuristic smoothing, not edit alignment.',
        'outside_alphabet_mass': 'All character position counts retained. Pair/triple tokens outside proposal alphabet aggregated into other-mass buckets; CV grams retain all characters.',
        'cv_classes': {'V': 'aeiou', 'C': 'other lowercase ASCII letters, including x/z', 'O': 'all other target characters'},
        'feature_weights': FEATURE_WEIGHTS, 'position_pseudocount_per_allowed_letter': POSITION_PSEUDOCOUNT,
        'conditional_backoff_strength': BACKOFF_STRENGTH,
        'score': 'Length-normalized weighted sum of position log probability, same-target bigram conditional log probability, same-target trigram conditional log probability, and soft CV-bigram conditional log probability. Missing initial-context terms are zero.',
        'beam': {'first_letters': ALPHABET, 'second_letters_per_first': 4, 'width': 24, 'finals_per_condition': 16},
        'sampling_attempts_per_length': 40000, 'temperatures': TEMPERATURES,
        'sampling_diversity': 'Every fourth draw fixes a rotating first letter; other draws sample all letters conditionally.',
        'proposal_pool_limit_per_length': 30000, 'selection_prefix_caps': [64, 128, None],
        'selected_per_length': 5000, 'certified_pruning_used': False,
        'scope': 'Heuristic proposals only; scores are neither modeled coverage nor probability of a Deep-cut correction. No universe completeness claim.'}
    feature_document = {'format': 'positional-feature-model-v1', 'source_sha256': metadata['source_sha256'],
        'index_identity': metadata['index_identity'], 'model_version': MODEL_VERSION, 'config': config,
        'domains': [models[length] for length in (7, 8)], 'feature_build_seconds': feature_seconds}
    save(output/'feature-model.json', feature_document)
    candidates = []; stats = []
    for length in (7, 8):
        selected, measured = propose(models[length], prior, seed+length)
        stats.append(measured)
        for row in selected:
            row['candidate_id'] = len(candidates); candidates.append(row)
    assert len(candidates) == 10000 and len({(r['core'], r['budget']) for r in candidates}) == 10000
    assert all((r['core'], 2) not in prior for r in candidates)
    candidate_path = output/'candidates.jsonl'
    with candidate_path.open('w', encoding='utf-8', newline='\n') as f:
        for row in candidates: f.write(json.dumps(row, ensure_ascii=True, sort_keys=True)+'\n')
    for item in prior_refs: assert sha(item['path']) == item['sha256'], 'Prior evaluation cache changed during generation'
    document = {'format': 'positional-candidate-generation-v1', 'status': 'generated_not_scored', 'created_utc': utc(),
        'source_sha256': metadata['source_sha256'], 'index_identity': metadata['index_identity'], 'model_version': MODEL_VERSION,
        'rules': metadata['rules'], 'prompt_count': metadata['prompt_count'],
        'profile': 'compact_without_x_or_z', 'raw_character_cap': 8, 'seed': seed,
        'candidate_count': len(candidates), 'candidates_sha256': sha(candidate_path),
        'candidates_path': str(candidate_path), 'config': config, 'domains': stats,
        'feature_build_seconds': feature_seconds, 'elapsed_seconds': time.perf_counter()-started,
        'prior_budget2_keys': len(prior), 'prior_cache_bindings': prior_refs,
        'bindings': {'implementation': binding(__file__), 'index_metadata': binding(index/'metadata.json'),
            'targets': binding(index/'targets.bin'), 'memberships': binding(index/'memberships.bin'),
            'questions': binding(index/'questions.json'), 'scorer': binding(ROOT/'scripts/global_deepcut_scorer.exe'),
            'feature_model': binding(output/'feature-model.json'), 'prior_evaluated_keys': binding(output/'prior-evaluated-keys.json')},
        'scored_candidates': 0, 'existing_caches_modified': False, 'generated_variant_archive': False,
        'scope': 'Exactly10,000 previously unscored normalized-core/budget2 pairs in this frozen proposal batch; 5,000 at core length7 and5,000 at length8. Generation is heuristic and bounded, and does not prove no-x/z optimality.'}
    save(output/'generation.json', document)
    return document


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=DEFAULT)
    parser.add_argument('--seed', type=int, default=SEED)
    args = parser.parse_args()
    result = build(args.output, args.seed)
    print(json.dumps({k: result[k] for k in ('status', 'candidate_count', 'candidates_sha256', 'feature_build_seconds', 'elapsed_seconds')}))
