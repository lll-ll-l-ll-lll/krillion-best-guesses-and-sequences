"""Build positional character-incidence certificates from the immutable index.

Only aggregated prompt masks and bounds are saved. The source index, cache,
prior certificates and native search engines are never changed.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import string
import struct
import time

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / 'outputs/global-search-max8'
INDEX = ROOT / 'outputs/global-deepcut-max8/index'


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def sha(path):
    result = hashlib.sha256()
    with Path(path).open('rb') as source:
        while chunk := source.read(4 * 1024 * 1024):
            result.update(chunk)
    return result.hexdigest()


def save(path, value):
    Path(path).write_text(json.dumps(value,ensure_ascii=True,indent=2)+'\n',encoding='utf-8')


def mask_weight(mask, weights):
    total = 0
    while mask:
        bit = mask & -mask
        total += weights[bit.bit_length()-1]
        mask ^= bit
    return total


def census(weights, metadata):
    domains = {length:{'radius':1 if length==6 else 2,'original_targets':0,
                       'positive_targets':0,'alphabet':set(),'masks':[{} for _ in range(length)]}
               for length in (6,7,8)}
    with (INDEX/'targets.bin').open('rb') as targets,(INDEX/'memberships.bin').open('rb') as members:
        assert targets.read(8)==b'KRDCI001' and members.read(8)==b'KRDCP001'
        total,=struct.unpack('<I',targets.read(4))
        member_total,prompt_count=struct.unpack('<II',members.read(8))
        assert total==member_total==metadata['target_count'] and prompt_count==len(weights)
        for _ in range(total):
            size,=struct.unpack('<H',targets.read(2))
            target=targets.read(size).decode('utf-8')
            count,=struct.unpack('<H',members.read(2))
            data=members.read(2*count)
            n=len(target)
            if not 5<=n<=10:
                continue
            ids=struct.unpack('<'+'H'*count,data)
            assert list(ids)==sorted(set(ids)) and all(q<prompt_count for q in ids)
            mask=sum(1<<q for q in ids if weights[q]>0)
            for length,domain in domains.items():
                radius=domain['radius']
                if abs(n-length)>radius:
                    continue
                domain['original_targets']+=1
                if not mask:
                    continue
                domain['positive_targets']+=1
                domain['alphabet'].update(target)
                # Forward scatter of each target character to every query
                # position reachable within the edit-count displacement.
                for j,c in enumerate(target):
                    for p in range(max(0,j-radius),min(length-1,j+radius)+1):
                        domain['masks'][p][c]=domain['masks'][p].get(c,0)|mask
        assert targets.read(1)==members.read(1)==b''
    rows=[]
    for length,domain in domains.items():
        encoded=[]
        for p,mapping in enumerate(domain['masks']):
            for c,mask in sorted(mapping.items()):
                encoded.append({'position':p,'char_hex':c.encode().hex(),
                    'mask_hex':mask.to_bytes((len(weights)+7)//8,'little').hex(),
                    'prompt_count':mask.bit_count(),'weight':mask_weight(mask,weights)})
        rows.append({'core_length':length,'radius':domain['radius'],
            'target_length_min':length-domain['radius'],'target_length_max':length+domain['radius'],
            'original_target_count':domain['original_targets'],
            'positive_weight_target_count':domain['positive_targets'],
            'alphabet_hex':''.join(sorted(domain['alphabet']|set(string.ascii_lowercase))).encode().hex(),
            'position_masks':encoded})
    return rows


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,default=BASE/'positional-character-bounds-design002')
    parser.add_argument('--weights',type=Path,default=BASE/'single-weight-design-002/weights.txt')
    parser.add_argument('--source-census',type=Path)
    parser.add_argument('--helper-upgrades',type=Path,nargs='*',default=[])
    args=parser.parse_args()
    started=time.perf_counter()
    output=args.output.resolve()
    if output.exists():
        raise FileExistsError('Choose a new output folder; existing certificates are immutable.')
    metadata=read(INDEX/'metadata.json')
    weights_path=args.weights.resolve()
    weights=[int(w) for w in weights_path.read_text().split()]
    assert len(weights)==metadata['prompt_count'] and all(w>=0 for w in weights)
    assert sum(weights)<=2**64-1
    weights_hash=sha(weights_path)
    assert sha(metadata['source_path'])==metadata['source_sha256']
    file_hashes={name:sha(INDEX/name) for name in metadata['files']}
    assert file_hashes=={name:entry['sha256'] for name,entry in metadata['files'].items()}
    u2_path=BASE/'two-sentinel-001/design002-result.json'
    u2=read(u2_path)
    u2_audit=read(BASE/'validation/two-sentinel-design002-audit.json')['sentinel_production_audit']
    assert sha(u2_path)==u2_audit['production_manifest_sha256']
    assert u2['source_sha256']==metadata['source_sha256'] and u2['index_identity']==metadata['index_identity']
    by_length={run['core_length']:run for run in u2['runs']}
    for run in by_length.values():
        assert run['weights_sha256']==weights_hash and sha(run['log_path'])==run['log_sha256']
    upgrades={}
    upgrade_receipts=[]
    for path in args.helper_upgrades:
        audited=read(path)
        assert audited['status']=='passed'
        for row in audited['helper_tightening_audit']['results']:
            assert row['source_sha256']==metadata['source_sha256'] and row['index_identity']==metadata['index_identity']
            assert row['weights_sha256']==weights_hash and sha(row['receipt_path'])==row['receipt_sha256']
            key=row['core_length'],row['sentinel_position']
            upgrades[key]=min(upgrades.get(key,2**64-1),row['certified_upper_bound'])
        upgrade_receipts.append({'path':str(path.resolve()),'sha256':sha(path)})
    output.mkdir(parents=True)
    if args.source_census:
        previous=read(args.source_census)
        assert previous['source_sha256']==metadata['source_sha256']
        assert previous['index_identity']==metadata['index_identity'] and previous['weights_sha256']==weights_hash
        domains=previous['domains']
    else:
        domains=census(weights,metadata)
    census_result={'status':'complete_positional_prompt_incidence','source_sha256':metadata['source_sha256'],
        'index_identity':metadata['index_identity'],'weights_sha256':weights_hash,
        'mask_scope':'positive_weight_prompts','prompt_count':len(weights),'domains':domains,
        'formula':'B[p,c] is the weighted prompt union over all eligible original targets with c at target index j satisfying abs(j-p)<=radius.',
        'index_file_hashes':file_hashes,'source_census':str(args.source_census.resolve()) if args.source_census else None,
        'source_census_sha256':sha(args.source_census) if args.source_census else None}
    census_path=output/'census.json'
    save(census_path,census_result)
    manifest={'status':'complete_positional_bound_inputs','created_utc':datetime.now(timezone.utc).isoformat(),
        'source_sha256':metadata['source_sha256'],'index_identity':metadata['index_identity'],
        'index_file_hashes':file_hashes,'weights_path':str(weights_path),'weights_sha256':weights_hash,
        'census_path':str(census_path),'census_sha256':sha(census_path),
        'u2_manifest_path':str(u2_path),'u2_manifest_sha256':sha(u2_path),
        'implementation_sha256':sha(Path(__file__)),'main_tables':[],'one_sentinel_tables':[],
        'helper_upgrade_audits':upgrade_receipts,
        'scope':'New aggregated positional incidence and conditional upper-bound tables only. '
                'Prior tables, source/index, cache and engines are unchanged. Native search completion is separate.'}
    for domain in domains:
        length=domain['core_length']
        alphabet=bytes.fromhex(domain['alphabet_hex']).decode()
        incidence={(row['position'],bytes.fromhex(row['char_hex']).decode()):row['weight'] for row in domain['position_masks']}
        aux=by_length[7 if length==6 else length]
        events=[json.loads(line) for line in Path(aux['log_path']).read_text().splitlines()]
        pairs={tuple(row['positions']):row['best_score'] for row in events if row['event']=='position'}
        helper_path=None
        if length==6:
            helpers=[pairs[p,6] for p in range(6)]
        else:
            helper_path=BASE/f'one-sentinel-002/decision60/L{length}-complete.json'
            if helper_path.exists():
                helper=read(helper_path)
                assert helper['weights_sha256']==weights_hash and helper['index_identity']==metadata['index_identity']
                helper_audit=read(BASE/f'validation/one-sentinel-L{length}-decisions-audit.json')['one_sentinel_decisions_audit']
                assert sha(helper_path)==helper_audit['decision_manifest_sha256']
                jobs={job['sentinel_position']:job for job in helper_audit['jobs']}
                assert set(jobs)==set(range(length))
                helpers=[jobs[p]['certified_upper_bound'] for p in range(length)]
                if 'position_upper_bounds' in helper:
                    assert helpers==helper['position_upper_bounds']
                else:
                    assert all(job['result']['complete'] and not job['result']['frontier'] for job in helper['jobs'])
            else:
                helpers=None
        if helpers is not None:
            base_helpers=helpers[:]
            helpers=[min(value,upgrades.get((length,p),value)) for p,value in enumerate(helpers)]
            table=output/f'main-L{length}.tsv'
            values=[(p,ord(c),min(sum(weights),helpers[p]+incidence.get((p,c),0))) for p in range(length) for c in alphabet]
            table.write_text(''.join(f'{p}\t{c}\t{b}\n' for p,c,b in values),encoding='ascii')
            manifest['main_tables'].append({'core_length':length,'path':str(table),'sha256':sha(table),
                'rows':len(values),'position_helper_upper_bounds':helpers,
                'base_position_helper_upper_bounds':base_helpers,
                'helper_receipt_path':str(helper_path) if helper_path else None,
                'helper_receipt_sha256':sha(helper_path) if helper_path else None,
                'choices_excluded_at_weighted_threshold79':sum(b<=79 for _,_,b in values)})
        if length in (7,8):
            for forced in range(length):
                table=output/f'one-sentinel-L{length}-p{forced}.tsv'
                values=[(p,ord(c),min(sum(weights),pairs[tuple(sorted((p,forced)))]+incidence.get((p,c),0)))
                        for p in range(length) if p!=forced for c in alphabet]
                table.write_text(''.join(f'{p}\t{c}\t{b}\n' for p,c,b in values),encoding='ascii')
                manifest['one_sentinel_tables'].append({'core_length':length,'sentinel_position':forced,
                    'path':str(table),'sha256':sha(table),'rows':len(values),
                    'sentinel_hex':aux['ready']['sentinel_hex'],
                    'u2_log_sha256':aux['log_sha256'],
                    'choices_excluded_at_decision60':sum(b<=60 for _,_,b in values)})
    manifest['elapsed_seconds']=time.perf_counter()-started
    save(output/'manifest.json',manifest)
    print(json.dumps({'status':manifest['status'],'main_lengths':[row['core_length'] for row in manifest['main_tables']],
        'one_sentinel_jobs':len(manifest['one_sentinel_tables']),'elapsed_seconds':manifest['elapsed_seconds']}))


if __name__=='__main__':
    main()
