"""Resume audited character-bound searches, replaying every native/table transition.

An explicitly imported one-job root proof is retained; changing pruning tables is
an audited migration, never a restart or a silent change to the search universe.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

from global_deepcut_cache import CoverageCache, OUTPUT, ROOT, read, save, sha
from run_global_bound_search import (decode_hex, eligible, exclusive_lock,
    execute_native, frontier_digest, prefix_free, replace_region, safe_output_path,
    utc, validate_native_result, verify_incumbent, weighted_score)

NATIVE = ROOT / 'scripts/global_character_bound_search.exe'
VERSION = 'character-bound-controller-v1'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical_hash(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def load_table(path, length):
    result = {}
    for line in Path(path).read_text(encoding='utf-8').splitlines():
        fields = line.split()
        if not fields:
            continue
        require(len(fields) == 3, 'Invalid character-bound row')
        position, scalar, bound = map(int, fields)
        require(0 <= position < length and 0 <= scalar <= 0x10ffff
                and not 0xd800 <= scalar <= 0xdfff and 0 <= bound < 2**64,
                'Invalid character-bound value')
        key = (position, chr(scalar))
        require(key not in result, 'Duplicate character-bound row')
        result[key] = bound
    return result


def tighten_frontier(frontier, table, score):
    """Keep every inherited region, lowering only by certified prefix bounds."""
    prefix_free(frontier)
    remaining, pruned = [], []
    for old in frontier:
        prefix = decode_hex(old['prefix_hex'])
        upper = min([old['upper_bound']] + [table[(p, c)] for p, c in enumerate(prefix) if (p, c) in table])
        new = {'prefix_hex': old['prefix_hex'], 'upper_bound': upper}
        if upper <= score:
            pruned.append({'previous': old, 'tightened': new})
        else:
            remaining.append(new)
    remaining.sort(key=lambda r: (-r['upper_bound'], len(decode_hex(r['prefix_hex'])), r['prefix_hex']))
    return remaining, pruned


def verify_witness(saved, cache, weights):
    require(eligible(saved['raw'], 'compact'), 'Witness is outside the compact universe')
    scored = cache.score(saved['raw'], 'compact')
    value = {'raw': saved['raw'], 'prompt_ids': scored['prompt_ids'],
             'score': weighted_score(scored['prompt_ids'], weights),
             'coverage_count': scored['coverage_count']}
    require(all(saved[k] == v for k, v in value.items()), 'Witness disagrees with full coverage scorer')
    return value


def current_identity(cache, weights_path, length):
    meta = cache.metadata
    require(sha(Path(meta['source_path'])) == meta['source_sha256'], 'Source bytes changed')
    return {'controller_format': VERSION, 'source_sha256': meta['source_sha256'],
        'index_identity': meta['index_identity'],
        'index_file_hashes': {k: v['sha256'] for k, v in meta['files'].items()},
        'model_version': meta['model_version'], 'rules': meta['rules'],
        'scorer_sha256': sha(cache.native), 'native_sha256': sha(NATIVE),
        'weights_sha256': sha(weights_path), 'core_length': length,
        'profile': 'compact', 'max_raw_length': 8, 'prompt_count': cache.prompt_count}


def verify_bound_bundle(folder, identity):
    """Verify copied premises against an independently issued audit receipt."""
    folder = Path(folder)
    manifest, audit, native_audit = (read(folder / n) for n in ('manifest.json', 'input-audit.json', 'native-audit.json'))
    require(audit['status'] == native_audit['status'] == 'passed', 'Bounds/native audit did not pass')
    require(native_audit['character_bound_audit']['native_sha256'] == identity['native_sha256'], 'Native audit identifies another binary')
    positional = 'positional_inputs_audit' in audit
    proof = audit['positional_inputs_audit'] if positional else audit['main_character_inputs_audit']
    expected_manifest = proof['manifest_sha256'] if positional else proof['main_bound_manifest_sha256']
    require(sha(folder / 'manifest.json') == expected_manifest, 'Bound manifest lacks its pinned independent audit')
    for key in ('source_sha256', 'index_identity', 'weights_sha256'):
        require(manifest[key] == proof[key] == identity[key], 'Bound premises use another ' + key)
    require(manifest['index_file_hashes'] == identity['index_file_hashes'], 'Bound index files differ')
    tables = manifest['main_tables'] if positional else manifest['tables']
    row = next(t for t in tables if t['core_length'] == identity['core_length'])
    proof_row = next(t for t in proof['main_tables' if positional else 'tables'] if t['core_length'] == identity['core_length'])
    expected_table = proof_row['sha256' if positional else 'bound_sha256']
    require(sha(folder / 'bounds.tsv') == row['sha256'] == expected_table, 'Bounds table bytes differ from audit')
    require(sha(folder / 'weights.txt') == identity['weights_sha256'], 'Weights bytes differ')
    table = load_table(folder / 'bounds.tsv', identity['core_length'])
    require(len(table) == row['rows'], 'Bounds row count differs')
    return table


def register_bundle(output, manifest_path, audit_path, native_audit_path, identity):
    manifest = read(manifest_path)
    rows = manifest.get('main_tables', manifest.get('tables'))
    row = next(t for t in rows if t['core_length'] == identity['core_length'])
    version = canonical_hash({'manifest': sha(manifest_path), 'audit': sha(audit_path),
        'native_audit': sha(native_audit_path), 'length': identity['core_length']})
    folder = output / 'bounds' / version
    inputs = {'manifest.json': manifest_path, 'input-audit.json': audit_path,
        'native-audit.json': native_audit_path, 'bounds.tsv': Path(row['path']),
        'weights.txt': Path(manifest['weights_path'])}
    if not folder.exists():
        folder.mkdir(parents=True)
        for name, source in inputs.items():
            (folder / name).write_bytes(Path(source).read_bytes())
    verify_bound_bundle(folder, identity)
    return {'version': version, 'files': {name: sha(folder / name) for name in inputs}}


def bundle_for(output, reference, identity):
    folder = safe_output_path(output, 'bounds/' + reference['version'])
    for name, digest in reference['files'].items():
        require(sha(safe_output_path(folder, name)) == digest, 'Registered bound evidence changed')
    return folder, verify_bound_bundle(folder, identity)


def read_events(path, failed=False):
    events = []
    lines = Path(path).read_bytes().splitlines()
    for i, line in enumerate(lines):
        try:
            events.append(json.loads(line))
        except (UnicodeDecodeError, json.JSONDecodeError):
            if failed and i == len(lines) - 1:
                break
            raise
    return events


def validate_job(receipt, folder, bundle, identity, cache, weights, alphabet=None):
    parent = receipt['parent']
    initial = verify_witness(receipt['initial_witness'], cache, weights)
    args = receipt['command']
    require(len(args) % 2 == 1 and sha(Path(args[0])) == identity['native_sha256'], 'Job command identifies another binary')
    options = dict(zip(args[1::2], args[2::2]))
    required = {'--targets','--memberships','--weights','--character-bounds','--core-length',
                '--max-raw-length','--profile','--prefix-hex','--incumbent','--time-limit'}
    require(len(options) == (len(args)-1)//2 and set(options) == required, 'Unexpected or duplicate native options')
    require(options['--profile'] == 'compact' and options['--max-raw-length'] == '8'
            and int(options['--core-length']) == identity['core_length']
            and options['--prefix-hex'] == parent['prefix_hex']
            and int(options['--incumbent']) == initial['score']
            and 0 < float(options['--time-limit']) <= 60, 'Job command scope changed')
    for option, name in (('--targets','targets.bin'), ('--memberships','memberships.bin')):
        require(Path(options[option]).resolve() == (cache.index / name).resolve(), 'Job index path changed')
    require(sha(Path(options['--weights'])) == identity['weights_sha256'], 'Job weights changed')
    require(sha(Path(options['--character-bounds'])) == sha(bundle / 'bounds.tsv'), 'Job bounds changed')
    for file, key in (('native.jsonl','stdout_sha256'),('native.stderr.txt','stderr_sha256')):
        require(sha(folder / file) == receipt[key], 'Native log bytes changed')
    success = receipt['returncode'] == 0 and not receipt['timed_out']
    events = read_events(folder / 'native.jsonl', not success)
    best = initial
    for event in events:
        if event.get('event') == 'incumbent':
            witness = verify_incumbent(event, cache, weights, 'compact', decode_hex(parent['prefix_hex']), identity['core_length'])
            require(witness['score'] > best['score'], 'Native incumbent did not strictly improve')
            best = {k: witness[k] for k in ('raw','prompt_ids','score','coverage_count')}
    require(best == receipt['final_witness'], 'Saved final witness disagrees with native events')
    if not success:
        return None, best, alphabet
    # A fresh prefix run may forget an inherited DP bound. Both bounds remain
    # valid, so validate native bounds against the full weight total, then take
    # min(native child bound, inherited parent bound) explicitly below.
    broad_parent = {'prefix_hex': parent['prefix_hex'], 'upper_bound': sum(weights)}
    children, found_alphabet = validate_native_result(events, broad_parent, initial['score'], best['score'],
        'compact', len(weights), alphabet, identity['core_length'])
    for event in (events[0], events[-1]):
        require(event['engine_version'] == 'global-character-bound-search-v1'
            and event['mask_scope'] == 'positive_weight_prompts'
            and event['character_bounds_sha256'] == sha(bundle / 'bounds.tsv')
            and event['character_bound_entries'] == len(load_table(bundle / 'bounds.tsv', identity['core_length'])), 'Native bounds metadata differs')
    ready = events[0]
    length = identity['core_length']
    allowance = 0 if min(length+1, 8) <= 4 else 1 if min(length+1, 8) <= 7 else 2
    count = sum(n for size,n in cache.metadata['length_histogram'].items() if abs(int(size)-length) <= allowance)
    require(ready['source_target_count'] == cache.metadata['target_count']
        and ready['length_eligible_target_count'] == count
        and ready['positive_weight_prompt_count'] == sum(w>0 for w in weights), 'Native target domain changed')
    children = [{'prefix_hex': c['prefix_hex'], 'upper_bound': min(c['upper_bound'], parent['upper_bound'])} for c in children]
    return children, best, found_alphabet


def replay(state, output, cache, weights):
    identity = state['identity']
    best = verify_witness(state['initial_witness'], cache, weights)
    frontier = [{'prefix_hex':'', 'upper_bound':sum(weights)}]
    alphabet, seen, active_bounds = None, set(), None
    for ref in state['receipts']:
        require(ref['path'] not in seen, 'Receipt was applied twice')
        seen.add(ref['path'])
        path = safe_output_path(output, ref['path'])
        require(sha(path) == ref['sha256'], 'Transition receipt bytes changed')
        receipt = read(path)
        require(receipt['before_frontier_sha256'] == frontier_digest(frontier), 'Receipt parent frontier differs')
        bundle, table = bundle_for(output, receipt['bounds'], identity)
        if receipt['kind'] == 'bound_migration':
            require(receipt['previous_bounds'] == active_bounds, 'Bounds migration predecessor differs')
            require(receipt['witness'] == best, 'Migration witness differs from replayed witness')
            frontier, closed = tighten_frontier(frontier, table, best['score'])
            require(receipt['closed_regions'] == closed, 'Table-backed prune receipt differs')
            active_bounds = receipt['bounds']
        elif receipt['kind'] == 'native_job':
            require(receipt['bounds'] == active_bounds or (active_bounds is None
                and len(seen) == 1 and receipt.get('imported_from') == state['import_job']),
                'Native job used a bounds version outside the replayed migration chain')
            require(frontier.count(receipt['parent']) == 1, 'Job parent is absent or duplicated')
            require(receipt['initial_witness'] == best, 'Job did not use replayed incumbent')
            children, best, alphabet = validate_job(receipt, path.parent, bundle, identity, cache, weights, alphabet)
            if children is not None:
                frontier, _ = replace_region(frontier, receipt['parent'], children, best['score'])
            # Interrupted jobs retain their parent, even if partial output found
            # a stronger witness. A later migration can safely prune it.
        else:
            raise ValueError('Unknown receipt transition')
        require(receipt['after_frontier_sha256'] == frontier_digest(frontier), 'Receipt result frontier differs')
    require(frontier == state['frontier'] and best == state['incumbent'], 'Saved state differs from complete receipt replay')
    require(active_bounds == state['active_bounds'], 'Active bounds differ from replayed migration')
    require(state['certified_weighted_upper_bound'] == max([best['score']] + [r['upper_bound'] for r in frontier]), 'Saved upper bound differs from replay')
    require(state['status'] == ('complete_fixed_length_bound' if not frontier else 'partial_fixed_length_search'), 'Saved completion status differs from replay')
    return frontier, best, alphabet


def persist(state, output):
    prefix_free(state['frontier'], state['identity']['core_length'])
    state['status'] = 'complete_fixed_length_bound' if not state['frontier'] else 'partial_fixed_length_search'
    state['certified_weighted_upper_bound'] = max([state['incumbent']['score']] + [r['upper_bound'] for r in state['frontier']])
    state['updated_utc'] = utc()
    state['global_optimum_certified'] = False
    save(output / 'state.json', state)


def append_receipt(state, output, path, receipt):
    save(path, receipt)
    state['receipts'].append({'path': str(path.relative_to(output)), 'sha256': sha(path)})
    persist(state, output)


def import_legacy(state, output, legacy, cache, weights):
    """Turn the already completed root job into a replayed first transition."""
    legacy = Path(legacy).resolve()
    meta, old = read(legacy/'metadata.json'), read(legacy/'result.json')
    require(meta['prefix_hex'] == '', 'Only a root checkpoint can seed a full fixed-length search')
    require(sha(legacy/'metadata.json') == old['metadata_sha256'], 'Imported metadata changed')
    for key in ('source_sha256','index_identity','native_sha256','weights_sha256','core_length'):
        require(meta[key] == state['identity'][key], 'Imported proof identity differs: '+key)
    for name,key in (('bounds-manifest.json','bounds_manifest_sha256'),('character-bounds.tsv','character_bounds_sha256'),
                     ('weights.txt','weights_sha256')):
        require(sha(legacy/name) == meta[key], 'Imported evidence changed')
    for key in ('input_audit','native_audit'):
        require(sha(Path(meta[key+'_path'])) == meta[key+'_sha256'], 'Imported independent audit changed')
    bound_ref = register_bundle(output, legacy/'bounds-manifest.json', Path(meta['input_audit_path']), Path(meta['native_audit_path']), state['identity'])
    folder = output/'jobs'/'000000-imported-root'; folder.mkdir(parents=True, exist_ok=True)
    for name in ('native.jsonl','native.stderr.txt','metadata.json','result.json'):
        (folder/name).write_bytes((legacy/name).read_bytes())
    require(old['native_stdout_sha256'] == sha(folder/'native.jsonl') and old['native_stderr_sha256'] == sha(folder/'native.stderr.txt'), 'Imported log bytes changed')
    require(meta['initial_full_cache_result']['raw'] == state['initial_witness']['raw']
        and meta['initial_weighted_score'] == state['initial_witness']['score'], 'Imported initial witness differs')
    final = state['initial_witness']
    for event in read_events(folder/'native.jsonl', old['returncode'] != 0 or old['timed_out']):
        if event.get('event') == 'incumbent':
            found = verify_incumbent(event, cache, weights, 'compact', '', state['identity']['core_length'])
            final = {k: found[k] for k in ('raw','prompt_ids','score','coverage_count')}
    receipt = {'kind':'native_job','imported_from':str(legacy),'bounds':bound_ref,
        'parent':state['frontier'][0], 'command':old['command'],
        'initial_witness':state['initial_witness'], 'final_witness':final,
        'returncode':old['returncode'],'timed_out':old['timed_out'],
        'stdout_sha256':sha(folder/'native.jsonl'),'stderr_sha256':sha(folder/'native.stderr.txt'),
        'before_frontier_sha256':frontier_digest(state['frontier']),
        'elapsed_seconds':old['elapsed_seconds']}
    bundle,_ = bundle_for(output, bound_ref, state['identity'])
    children, best, _ = validate_job(receipt, folder, bundle, state['identity'], cache, weights)
    require(children is not None, 'Imported root must have a completed native checkpoint')
    require(children == old['pending_frontier'], 'Imported saved frontier disagrees with its native log')
    state['frontier'],_ = replace_region(state['frontier'], receipt['parent'], children, best['score'])
    state['incumbent'] = best
    receipt['after_frontier_sha256'] = frontier_digest(state['frontier'])
    append_receipt(state, output, folder/'receipt.json', receipt)


def run(output, length, manifest, input_audit, native_audit, raw='maras', expected_score=79,
        jobs=1, seconds=30, cache_path=None, import_job=None, prefix_hex=None):
    output = Path(output).resolve()
    require(length in range(9) and 0 < seconds <= 60 and jobs >= 0, 'Invalid controller limits')
    manifest = Path(manifest).resolve(); weights_path = Path(read(manifest)['weights_path'])
    weights = [int(w) for w in weights_path.read_text().split()]
    require(all(0 <= w < 2**64 for w in weights) and sum(weights) < 2**64, 'Weights overflow u64')
    cache_path = Path(cache_path).resolve() if cache_path else output/'proof-cache.sqlite'
    with exclusive_lock(output/'controller.lock'), exclusive_lock(cache_path.with_suffix('.search-controller.lock')):
        cache = CoverageCache(cache=cache_path)
        try:
            require(len(weights) == cache.prompt_count, 'Wrong number of weights')
            identity = current_identity(cache, weights_path, length)
            if (output/'state.json').exists():
                state = read(output/'state.json')
                require(state['identity'] == identity, 'Immutable search identity changed')
                require(import_job is None or str(Path(import_job).resolve()) == state['import_job'], 'Imported root changed')
                replay(state, output, cache, weights)
            else:
                require(not (output/'jobs').exists(), 'Fresh output contains unregistered job evidence')
                scored = cache.score(raw,'compact')
                witness = {'raw':raw,'prompt_ids':scored['prompt_ids'],'coverage_count':scored['coverage_count'],
                           'score':weighted_score(scored['prompt_ids'],weights)}
                require(witness['score'] == expected_score, 'Requested threshold is not witnessed')
                verify_witness(witness,cache,weights)
                state = {'identity':identity,'created_utc':utc(),'initial_witness':witness,'incumbent':witness,
                    'frontier':[{'prefix_hex':'','upper_bound':sum(weights)}], 'receipts':[], 'active_bounds':None,
                    'import_job':str(Path(import_job).resolve()) if import_job else None,
                    'scope':'No-improvement certificate for one fixed core length only; a feasible global compact incumbent can come from another length.'}
                persist(state,output)
            if state['import_job'] and not state['receipts']:
                import_legacy(state,output,state['import_job'],cache,weights)
            bounds = register_bundle(output,manifest,Path(input_audit),Path(native_audit),identity)
            bundle,table = bundle_for(output,bounds,identity)
            # Every invocation explicitly reapplies the chosen certified bounds.
            before = frontier_digest(state['frontier'])
            new,closed = tighten_frontier(state['frontier'],table,state['incumbent']['score'])
            migration = {'kind':'bound_migration','bounds':bounds,'previous_bounds':state['active_bounds'],
                'witness':state['incumbent'],'before_frontier_sha256':before,
                'after_frontier_sha256':frontier_digest(new),'closed_regions':closed,
                'controller_sha256':sha(Path(__file__)),'created_utc':utc()}
            state['frontier'],state['active_bounds'] = new,bounds
            receipt_path=output/'transitions'/f'{len(state["receipts"]):06d}-bounds.json'
            append_receipt(state,output,receipt_path,migration)
            alphabet = replay(state,output,cache,weights)[2]
            for _ in range(jobs):
                if not state['frontier']:
                    break
                parent = next((r for r in state['frontier'] if r['prefix_hex']==prefix_hex),None) if prefix_hex is not None else state['frontier'][0]
                require(parent is not None, 'Requested prefix is not an inherited pending region')
                attempt = len(state['receipts'])
                folder=output/'jobs'/f'{attempt:06d}'; suffix=0
                while folder.exists():
                    suffix+=1;folder=output/'jobs'/f'{attempt:06d}-retry{suffix}'
                folder.mkdir(parents=True)
                command=[str(NATIVE),'--targets',str(cache.index/'targets.bin'),'--memberships',str(cache.index/'memberships.bin'),
                    '--weights',str(bundle/'weights.txt'),'--character-bounds',str(bundle/'bounds.tsv'),
                    '--core-length',str(length),'--max-raw-length','8','--profile','compact',
                    '--prefix-hex',parent['prefix_hex'],'--incumbent',str(state['incumbent']['score']),'--time-limit',str(seconds)]
                save(folder/'attempt.json',{'command':command,'parent':parent,'bounds':bounds,'started_utc':utc(),
                    'before_frontier_sha256':frontier_digest(state['frontier']),'controller_sha256':sha(Path(__file__))})
                execution=execute_native(command,folder/'native.jsonl',folder/'native.stderr.txt',seconds+30)
                best=state['incumbent']
                for event in execution['events']:
                    if event.get('event')=='incumbent':
                        found=verify_incumbent(event,cache,weights,'compact',decode_hex(parent['prefix_hex']),length)
                        require(found['score']>best['score'],'Native incumbent failed to improve')
                        best={k:found[k] for k in ('raw','prompt_ids','score','coverage_count')}
                receipt={'kind':'native_job','bounds':bounds,'parent':parent,'command':command,
                    'initial_witness':state['incumbent'],'final_witness':best,
                    'returncode':execution['returncode'],'timed_out':execution['timed_out'],
                    'stdout_sha256':sha(folder/'native.jsonl'),'stderr_sha256':sha(folder/'native.stderr.txt'),
                    'before_frontier_sha256':frontier_digest(state['frontier']),
                    'elapsed_seconds':execution['seconds'],'controller_sha256':sha(Path(__file__))}
                children,best,alphabet=validate_job(receipt,folder,bundle,identity,cache,weights,alphabet)
                if children is not None:
                    state['frontier'],_=replace_region(state['frontier'],parent,children,best['score'])
                state['incumbent']=best
                receipt['after_frontier_sha256']=frontier_digest(state['frontier'])
                append_receipt(state,output,folder/'receipt.json',receipt)
                prefix_hex=None
            replay(state,output,cache,weights)
            return state
        finally:
            cache.close()


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--core-length',type=int,required=True)
    parser.add_argument('--manifest',type=Path,required=True)
    parser.add_argument('--input-audit',type=Path,required=True)
    parser.add_argument('--native-audit',type=Path,required=True)
    parser.add_argument('--incumbent',default='maras')
    parser.add_argument('--expected-score',type=int,default=79)
    parser.add_argument('--jobs',type=int,default=1)
    parser.add_argument('--seconds',type=float,default=30)
    parser.add_argument('--cache',type=Path)
    parser.add_argument('--import-job',type=Path)
    parser.add_argument('--prefix-hex')
    a=parser.parse_args()
    result=run(a.output,a.core_length,a.manifest,a.input_audit,a.native_audit,a.incumbent,a.expected_score,
        a.jobs,a.seconds,a.cache,a.import_job,a.prefix_hex)
    print(json.dumps({'status':result['status'],'score':result['incumbent']['score'],
        'upper':result['certified_weighted_upper_bound'],'pending_regions':len(result['frontier']),
        'receipt_count':len(result['receipts'])}),flush=True)
