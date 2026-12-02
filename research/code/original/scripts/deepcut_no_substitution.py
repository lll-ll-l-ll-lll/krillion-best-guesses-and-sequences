"""Finite no-substitution Deep-cut candidate model, not a live-game matcher.

Normalize originals once. Compact candidates contain either the normalized
answer, one/two letter omissions, or one adjacent-letter swap. Each eligible
core has its unsuffixed and terminal-s raw representations. No insertions,
replacements, mixed edit families, inferred aliases, or padding are generated.
Original and lowercase-original spellings are also preserved as literal input.
"""
from __future__ import annotations

import re

MODEL = 'deepcut-no-substitution-v2'
MAX_LENGTH = 256
VERBATIM = 1
NORMALIZED = 2
TYPO = 4
_LEADING_THE = re.compile(r'^the\s+')
_WHITESPACE = re.compile(r'\s+')


def normalize(text: str) -> str:
    """Apply to an original string exactly once; terminal-s removal is not idempotent."""
    text = _LEADING_THE.sub('', text.strip().lower(), count=1)
    text = _WHITESPACE.sub('', text)
    return text[:-1] if text.endswith('s') else text


def typo_budget(raw_length: int) -> int:
    return 0 if raw_length <= 4 else 1 if raw_length <= 7 else 2


def compact_variants(normalized: str, *, sort: bool = True) -> list[tuple[str, int]]:
    """Generate compact raw guesses from an ALREADY normalized target.

    Returns unique (raw_guess, flags) pairs. NORMALIZED means zero edits;
    TYPO means a permitted omission or swap. This function cannot assign
    VERBATIM because it does not receive the original answer spelling.

    sort=False preserves deterministic generation order and avoids sorting
    costs when a downstream bulk pipeline orders its own output.
    """
    n = len(normalized)
    if n > MAX_LENGTH + 2:
        return []
    variants: dict[str, int] = {}

    def emit(core: str, edits: int) -> None:
        flags = NORMALIZED if edits == 0 else TYPO
        size = len(core)
        if core and not core.endswith('s') and size <= MAX_LENGTH and edits <= typo_budget(size):
            variants[core] = variants.get(core, 0) | flags
        # The preimage of a core ending in s needs ss in raw input. Do not
        # normalize the core again: glass -> glas -> gla is not equivalent.
        if size < MAX_LENGTH and edits <= typo_budget(size + 1):
            raw = core + 's'
            variants[raw] = variants.get(raw, 0) | flags

    emit(normalized, 0)
    letters = [i for i, char in enumerate(normalized) if char.isalpha()]
    if n >= 5:  # An omission plus suffix cannot reach the one-edit gate sooner.
        for i in letters:
            emit(normalized[:i] + normalized[i + 1:], 1)
    if n >= 9:  # Two omissions plus suffix must still reach eight typed characters.
        for offset, i in enumerate(letters):
            prefix = normalized[:i]
            for j in letters[offset + 1:]:
                emit(prefix + normalized[i + 1:j] + normalized[j + 1:], 2)
    if n >= 4:
        for i in range(n - 1):
            left, right = normalized[i:i + 2]
            if left != right and left.isalpha() and right.isalpha():
                emit(normalized[:i] + right + left + normalized[i + 2:], 1)
    return sorted(variants.items()) if sort else list(variants.items())


def generate_variants(original: str, *, sort: bool = True) -> list[tuple[str, int]]:
    """Include compact candidates plus original and lowercase literal spellings.

    VERBATIM is set for both literal case forms. These always also carry
    NORMALIZED. Raw input length uses Unicode code points, as in v1.
    """
    variants = dict(compact_variants(normalize(original), sort=False))
    for raw in (original, original.lower()):
        if raw.strip() and 1 <= len(raw) <= MAX_LENGTH:
            variants[raw] = variants.get(raw, 0) | VERBATIM | NORMALIZED
    return sorted(variants.items()) if sort else list(variants.items())


def independent_edit_count(target: str, core: str) -> int | None:
    """Recognize allowed compact transformations without invoking generation."""
    if core == target:
        return 0
    removed_count = len(target) - len(core)
    if removed_count in (1, 2):
        position = 0
        removed = 0
        for char in target:
            if position < len(core) and char == core[position]:
                position += 1
            elif char.isalpha():
                removed += 1
            else:
                return None
        return removed_count if position == len(core) and removed == removed_count else None
    if removed_count != 0:
        return None
    mismatches = [i for i, (left, right) in enumerate(zip(target, core)) if left != right]
    if len(mismatches) != 2:
        return None
    i, j = mismatches
    if j == i + 1 and target[i:j + 1].isalpha() and core[i] == target[j] and core[j] == target[i]:
        return 1
    return None


def classify_variant(original: str, guess: str) -> int:
    """Independently validate a guess and return its exact flags, or zero."""
    if not 1 <= len(guess) <= MAX_LENGTH or not guess.strip():
        return 0
    if guess == original or guess == original.lower():
        return VERBATIM | NORMALIZED
    if guess != guess.lower() or any(char.isspace() for char in guess):
        return 0
    edits = independent_edit_count(normalize(original), normalize(guess))
    if edits is None or edits > typo_budget(len(guess)):
        return 0
    return NORMALIZED if edits == 0 else TYPO


def validate_variant(original: str, guess: str, flags: int | None = None) -> bool:
    """Validate membership and, when provided, exact per-answer flags."""
    classified = classify_variant(original, guess)
    return bool(classified) and (flags is None or flags == classified)
