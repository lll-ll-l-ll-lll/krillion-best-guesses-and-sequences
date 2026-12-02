"""Shared full-rule model and file helpers for the portable pool optimizer."""
from pathlib import Path
import hashlib
import json
import re

MODEL_VERSION = 'global-deepcut-full-damerau-max8-v1'
RULES = {'normalization': 'Apply once: strip outer whitespace, lowercase, remove leading whole-word the followed by whitespace, remove all whitespace, remove one final s.', 'distance': 'Unrestricted Damerau-Levenshtein, unit insertion/deletion/substitution/adjacent transposition, including mixed edits.', 'allowance': 'Raw Unicode codepoints: lengths1-4=>0,5-7=>1,8=>2.', 'raw_length_limit': 8, 'target_tier': 'deepcut', 'source': 'official only', 'coverage': 'Count a prompt once if any indexed Deep-cut target matches.', 'compact': 'Raw input is lowercase and contains no whitespace.', 'ideal_normalization': 'Allow case, The and whitespace; ignored characters count toward raw length. Padding behavior is conditional, not live verified.', 'aliases': 'No inferred aliases.', 'index_scope': 'All normalized Deep-cut targets, with no target-length truncation. This preserves Unicode lowercase expansions.'}

def normalize(text):
    text = re.sub(r'^the\s+', '', text.strip().lower(), count=1)
    text = re.sub(r'\s+', '', text)
    return text[:-1] if text.endswith('s') else text

def validate_guess(raw, profile):
    if not isinstance(raw,str) or not raw.strip() or not 1 <= len(raw) <= 8:
        raise ValueError('Guess must contain1..8 Unicode codepoints and cannot be whitespace only.')
    if profile not in ('compact','ideal_normalization'):
        raise ValueError('Unknown profile')
    if profile == 'compact' and (raw.lower()!=raw or any(c.isspace() for c in raw)):
        raise ValueError('Compact inputs must be lowercase without whitespace.')
    return normalize(raw), 0 if len(raw)<=4 else 1 if len(raw)<=7 else 2

def sha(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda:f.read(4*1024*1024), b''):
            h.update(block)
    return h.hexdigest()

def save(path,value):
    path=Path(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_suffix(path.suffix+'.tmp')
    tmp.write_text(json.dumps(value,ensure_ascii=True,indent=2)+'\n',encoding='utf-8')
    tmp.replace(path)
