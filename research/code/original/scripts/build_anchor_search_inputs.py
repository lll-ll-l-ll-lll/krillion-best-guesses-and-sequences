"""Build complete selected-bank domains for an improving compact single guess.

No guesses or edit variants are generated.  If the incumbent covers B of N
prompts, every strict improvement must hit one of any N-B selected banks.
Whole-target neighborhoods from their union therefore cover every improvement.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import string
import struct
import time

from global_deepcut_cache import ROOT, MODEL_VERSION, RULES, read, save, sha, utc


@dataclass(slots=True)
class Target:
    source_id: int
    text: str
    qids: tuple[int, ...]


def parse_targets(target_data, member_data, metadata):
    """Validate the full binary index, retaining only lengths needed by L7/L8."""
    if target_data[:8] != b'KRDCI001' or member_data[:8] != b'KRDCP001':
        raise ValueError('Invalid index magic')
    count = struct.unpack_from('<I', target_data, 8)[0]
    member_count, prompt_count = struct.unpack_from('<II', member_data, 8)
    if (count != member_count or count != metadata['target_count'] or
            prompt_count != metadata['prompt_count']):
        raise ValueError('Index header identity mismatch')
    tp, mp, total, previous = 12, 16, 0, None
    targets = []
    for source_id in range(count):
        size = struct.unpack_from('<H', target_data, tp)[0]
        tp += 2
        text = target_data[tp:tp + size].decode('utf-8')
        tp += size
        if tp > len(target_data) or (previous is not None and text <= previous):
            raise ValueError('Truncated, duplicated or unordered target')
        previous = text
        n = struct.unpack_from('<H', member_data, mp)[0]
        mp += 2
        qids = struct.unpack_from('<' + str(n) + 'H', member_data, mp)
        mp += n * 2
        if not qids or qids[-1] >= prompt_count or any(a >= b for a, b in zip(qids, qids[1:])):
            raise ValueError('Invalid prompt membership')
        total += n
        if 5 <= len(text) <= 10:
            if text.lower() != text or any(c.isspace() for c in text):
                raise ValueError('Noncompact target in relevant alphabet')
            targets.append(Target(source_id, text, qids))
    if tp != len(target_data) or mp != len(member_data):
        raise ValueError('Trailing or truncated index data')
    if total != metadata['target_prompt_memberships']:
        raise ValueError('Target-prompt membership count mismatch')
    return targets


def select_banks(targets, length, prompt_count, baseline):
    if length not in (7, 8) or not 0 <= baseline < prompt_count:
        raise ValueError('Expected L7/L8 and a feasible baseline below prompt count')
    relevant = [t for t in targets if abs(len(t.text) - length) <= 2]
    counts = [0] * prompt_count
    alphabet = set(string.ascii_lowercase)
    for target in relevant:
        alphabet.update(target.text)
        for qid in target.qids:
            counts[qid] += 1
    ranking = sorted(range(prompt_count), key=lambda qid: (counts[qid], qid))
    selected = set(ranking[:prompt_count - baseline])
    anchors = [t for t in relevant if any(qid in selected for qid in t.qids)]
    return relevant, anchors, counts, ranking, selected, ''.join(sorted(alphabet))


def binding(path):
    return {'path': str(Path(path).resolve()), 'sha256': sha(path)}


def verified_baseline(receipt_path, metadata):
    receipt = read(receipt_path)
    for key in ('source_sha256', 'index_identity', 'model_version'):
        if receipt[key] != metadata[key]:
            raise ValueError('Baseline receipt has a different ' + key)
    if receipt['status'] != 'independently_audited_partial_proof' or receipt['profile'] != 'compact' or receipt['max_raw_length'] != 8:
        raise ValueError('Baseline receipt scope mismatch')
    witness = receipt['best_verified_single']
    if witness['denominator'] != metadata['prompt_count']:
        raise ValueError('Baseline prompt denominator mismatch')
    evidence = receipt['long_lengths'][0]
    audit_path = ROOT / evidence['audit']['path']
    snapshot_path = ROOT / evidence['snapshot']['path']
    if sha(audit_path) != evidence['audit']['sha256'] or sha(snapshot_path) != evidence['snapshot']['sha256']:
        raise ValueError('Baseline audit or snapshot bytes changed')
    audit, snapshot = read(audit_path), read(snapshot_path)
    baseline = snapshot['baseline']
    if audit['status'] != 'passed' or audit['state_sha256'] != sha(snapshot_path):
        raise ValueError('Baseline audit did not pass for the supplied snapshot')
    for key in ('source_sha256', 'index_identity', 'model_version'):
        if snapshot['identity'][key] != metadata[key]:
            raise ValueError('Baseline snapshot identity mismatch')
    if snapshot['identity']['index_file_hashes'] != {name: row['sha256'] for name, row in metadata['files'].items()}:
        raise ValueError('Baseline snapshot index bytes differ')
    ids = baseline['prompt_ids']
    if (baseline['raw'] != witness['raw'] or baseline['coverage_count'] != witness['coverage'] or
            len(ids) != witness['coverage'] or len(set(ids)) != len(ids) or
            any(not 0 <= qid < metadata['prompt_count'] for qid in ids)):
        raise ValueError('Baseline witness mismatch')
    return {**witness, 'receipt': binding(receipt_path), 'independent_audit': binding(audit_path),
            'audited_snapshot': binding(snapshot_path), 'scoring_scope': 'Full original index; inherited independent RapidFuzz audit, not rescored by this builder.'}


def write_length(output, length, targets, metadata, common):
    count, baseline = metadata['prompt_count'], common['baseline']['coverage']
    relevant, anchors, counts, ranking, selected, alphabet = select_banks(targets, length, count, baseline)
    folder = output / f'L{length}'
    folder.mkdir()
    with (folder / 'anchors.tsv').open('w', encoding='utf-8', newline='\n') as handle:
        for target in anchors:
            handle.write(f'{target.source_id}\t{target.text}\n')
    (folder / 'alphabet.txt').write_bytes(''.join(c + '\n' for c in alphabet).encode('utf-8'))
    save(folder / 'selected-prompts.json', {'selection_order': ranking[:len(selected)],
        'selected_qids': sorted(selected), 'omitted_qids': sorted(set(range(count)) - selected),
        'all_prompt_eligible_target_counts': counts,
        'selection_rule': 'Ascending eligible distinct normalized target count, then numeric qid; choose N-baseline banks.'})
    manifest = {**common, 'status': 'built_pending_independent_audit', 'core_length': length,
        'profile': 'compact', 'max_raw_length': 8, 'distance_budget': 2,
        'eligible_target_lengths': [length - 2, length + 2],
        'raw_representative': 'core + terminal s (8 typed characters)' if length == 7 else 'core itself (8 typed characters); exclude terminal-s cores',
        'selected_bank_count': len(selected), 'omitted_bank_count': count - len(selected),
        'global_eligible_target_count': len(relevant),
        'global_eligible_memberships': sum(len(t.qids) for t in relevant),
        'anchor_target_count': len(anchors), 'selected_bank_memberships': sum(counts[qid] for qid in selected),
        'anchor_target_full_memberships': sum(len(t.qids) for t in anchors),
        'anchor_fraction_of_global_eligible_targets': len(anchors) / len(relevant),
        'max_selected_bank_eligible_targets': max((counts[qid] for qid in selected), default=0),
        'zero_eligible_target_banks': counts.count(0),
        'alphabet_size': len(alphabet), 'alphabet_hex': alphabet.encode().hex(),
        'alphabet_sha256': hashlib.sha256(alphabet.encode()).hexdigest(),
        'alphabet_scope': 'a-z plus every character in every globally length-eligible target, before selected-bank filtering; no local absent-symbol equivalence pruning.',
        'anchor_order': 'Strictly increasing original zero-based target ID; anchors.tsv has no header and contains target_id TAB normalized target LF.',
        'deduplication': 'Every unique normalized target has one original index record; anchor union emits that record once regardless of selected-bank memberships.',
        'files': {name: {'bytes': (folder / name).stat().st_size, 'sha256': sha(folder / name)}
                  for name in ('anchors.tsv', 'alphabet.txt', 'selected-prompts.json')}}
    save(folder / 'manifest.json', manifest)
    return manifest


def build(index, baseline_receipt, output):
    started = time.perf_counter()
    index, baseline_receipt, output = (Path(p).resolve() for p in (index, baseline_receipt, output))
    if output.exists():
        raise FileExistsError('Anchor inputs are immutable; choose a fresh output directory')
    metadata = read(index / 'metadata.json')
    if metadata['status'] != 'complete' or metadata['model_version'] != MODEL_VERSION or metadata['rules'] != RULES:
        raise ValueError('Unsupported source index model')
    hashes = {name: sha(index / name) for name in ('targets.bin', 'memberships.bin', 'questions.json')}
    if hashes != {name: row['sha256'] for name, row in metadata['files'].items()}:
        raise ValueError('Original index payload bytes changed')
    if any((index / name).stat().st_size != row['bytes'] for name, row in metadata['files'].items()):
        raise ValueError('Original index file size mismatch')
    identity_payload = {key: metadata[key] for key in ('source_sha256', 'model_version', 'rules')}
    identity_payload['files'] = metadata['files']
    if hashlib.sha256(json.dumps(identity_payload, sort_keys=True).encode()).hexdigest() != metadata['index_identity']:
        raise ValueError('Original index identity does not match its payload bindings')
    if sha(Path(metadata['source_path'])) != metadata['source_sha256']:
        raise ValueError('Original source bytes changed')
    questions = read(index / 'questions.json')
    if [q['qid'] for q in questions] != list(range(metadata['prompt_count'])):
        raise ValueError('Question identity/order mismatch')
    baseline = verified_baseline(baseline_receipt, metadata)
    if baseline['raw'] != 'maras' or baseline['coverage'] != 154 or metadata['prompt_count'] != 993:
        raise ValueError('This benchmark is pinned to maras154 across993 prompts')
    targets = parse_targets((index / 'targets.bin').read_bytes(), (index / 'memberships.bin').read_bytes(), metadata)
    common = {'created_utc': utc(), 'format': 'anchor-search-inputs-v1',
        'source_sha256': metadata['source_sha256'], 'source_path': metadata['source_path'],
        'index_identity': metadata['index_identity'], 'index_file_hashes': hashes,
        'original_index_path': str(index), 'original_index_metadata_sha256': sha(index / 'metadata.json'),
        'original_target_count': metadata['target_count'], 'model_version': metadata['model_version'],
        'rules': metadata['rules'], 'prompt_count': metadata['prompt_count'], 'baseline': baseline,
        'implementation_sha256': sha(__file__), 'generated_variants': 0,
        'completeness_argument': {'N': 993, 'baseline': 154, 'selected': 839, 'omitted': 154,
            'strict_improvement_minimum': 155,
            'statement': 'Any guess covering at least155 of993 prompts must cover at least one of839 selected banks, since only154 lie outside. Enumerating every valid compact radius2 candidate around every selected eligible target therefore includes every improvement for this fixed length. All candidates must still be scored against all993 original prompt banks.',
            'limits': 'Input completeness only. This builder does not enumerate candidates or establish an optimum. Outside-alphabet dominance follows the existing compact-domain proof; full relevant global alphabet is retained.'}}
    output.mkdir(parents=True)
    domains = [write_length(output, length, targets, metadata, common) for length in (7, 8)]
    result = {**common, 'status': 'built_pending_independent_audit',
        'domains': [{'core_length': d['core_length'], 'anchor_target_count': d['anchor_target_count'],
                     'global_eligible_target_count': d['global_eligible_target_count'], 'alphabet_size': d['alphabet_size'],
                     'manifest': binding(output / f'L{d["core_length"]}' / 'manifest.json')} for d in domains],
        'elapsed_seconds': time.perf_counter() - started}
    save(output / 'manifest.json', result)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--index', type=Path, default=ROOT / 'outputs/global-deepcut-max8/index')
    parser.add_argument('--baseline-receipt', type=Path, default=ROOT / 'outputs/global-search-max8/single-proof-2026-12-02/result.json')
    parser.add_argument('--output', type=Path, default=ROOT / 'outputs/global-search-max8/anchor-benchmark-001/inputs')
    args = parser.parse_args()
    result = build(args.index, args.baseline_receipt, args.output)
    print(json.dumps({'status': result['status'], 'domains': result['domains'], 'elapsed_seconds': result['elapsed_seconds']}))
