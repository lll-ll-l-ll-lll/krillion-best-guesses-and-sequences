"""Immutable auxiliary-input registry for equivalent native search datasets.

The full scoring index and semantic search identity never change. Every job that
uses an auxiliary dataset pins its separately audited registry reference.
"""
import hashlib
import json
from pathlib import Path
import shutil


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def require(value, message):
    if not value:
        raise ValueError(message)


def check(manifest, audit, identity, manifest_hash):
    require(audit['status'] == 'passed' and audit['manifest_sha256'] == manifest_hash,
            'Search inputs lack a matching independent equivalence audit')
    for key in ('source_sha256', 'index_identity', 'index_file_hashes', 'model_version',
                'rules', 'weights_sha256', 'prompt_count', 'core_length'):
        require(manifest[key] == audit[key] == identity[key], 'Search-input identity differs: ' + key)
    for key in ('every_positive_relevant_target_preserved', 'original_record_and_posting_bytes_preserved',
                'full_relevant_alphabet_preserved', 'source_order_preserved'):
        require(audit[key] is True, 'Missing search-input equivalence premise: ' + key)
    for key in ('derived_target_count', 'positive_target_count', 'original_relevant_target_count',
                'full_alphabet_hex', 'files'):
        require(manifest[key] == audit[key], 'Audited search-input metadata differs: ' + key)
    require(manifest['allowance'] == 2 and manifest['max_raw_length'] == 8
            and manifest['profile'] == 'compact', 'Search-input domain differs')
    require(set(manifest['files']) == {'targets.bin', 'memberships.bin', 'source-ids.u32'},
            'Unexpected search-input payloads')


def verify_inputs(output, identity, reference):
    key = reference['id']
    require(len(key) == 64 and all(c in '0123456789abcdef' for c in key), 'Invalid registry identifier')
    expected = hashlib.sha256((reference['manifest_sha256'] + ':' + reference['audit_sha256']).encode()).hexdigest()
    require(key == expected, 'Registry key does not bind its evidence')
    folder = Path(output) / 'search-inputs' / key
    require(sha(folder / 'manifest.json') == reference['manifest_sha256'], 'Registered search manifest changed')
    require(sha(folder / 'audit.json') == reference['audit_sha256'], 'Registered search audit changed')
    manifest, audit = read(folder / 'manifest.json'), read(folder / 'audit.json')
    check(manifest, audit, identity, reference['manifest_sha256'])
    for name, spec in manifest['files'].items():
        path = folder / name
        require(path.stat().st_size == spec['bytes'] and sha(path) == spec['sha256'],
                'Registered search payload changed: ' + name)
    return {'targets': folder / 'targets.bin', 'memberships': folder / 'memberships.bin',
            'source_target_count': manifest['derived_target_count'],
            'length_eligible_target_count': manifest['derived_target_count'],
            'positive_target_count': manifest['positive_target_count'],
            'full_alphabet_hex': manifest['full_alphabet_hex'], 'reference': reference}


def register_inputs(output, identity, manifest_path=None, audit_path=None):
    require((manifest_path is None) == (audit_path is None),
            'Search-input manifest and independent audit are required together')
    if manifest_path is None:
        return None
    manifest_path, audit_path = Path(manifest_path).resolve(), Path(audit_path).resolve()
    manifest_hash, audit_hash = sha(manifest_path), sha(audit_path)
    manifest, audit = read(manifest_path), read(audit_path)
    check(manifest, audit, identity, manifest_hash)
    key = hashlib.sha256((manifest_hash + ':' + audit_hash).encode()).hexdigest()
    reference = {'id': key, 'manifest_sha256': manifest_hash, 'audit_sha256': audit_hash}
    folder = Path(output) / 'search-inputs' / key
    folder.mkdir(parents=True, exist_ok=True)
    sources = {'manifest.json': manifest_path, 'audit.json': audit_path,
               **{name: manifest_path.parent / name for name in manifest['files']}}
    for name, source in sources.items():
        destination = folder / name
        if destination.exists():
            require(sha(destination) == sha(source), 'Existing search registry evidence changed')
        else:
            shutil.copyfile(source, destination)
    return verify_inputs(output, identity, reference)
