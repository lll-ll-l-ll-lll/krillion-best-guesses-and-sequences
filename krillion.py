"""Query the published historical Krillion Deep-cut index without generating variants.

The bundled coverage cache is always opened read-only. Uncached inputs are
scored with RapidFuzz's unrestricted Damerau-Levenshtein implementation and
are returned to the caller without changing the historical cache.
"""
from __future__ import annotations

import argparse
from array import array
from collections import Counter, defaultdict
import hashlib
import json
import mmap
from pathlib import Path
import re
import sqlite3
import struct
import sys
import time

MODEL_VERSION = "global-deepcut-full-damerau-max8-v1"
HISTORICAL_ENGINE_SHA256 = "708475bc6461095f2d84c22c0498d90eabaf295eee546da3f5f94988784ae301"
RULES = {
    "normalization": "Apply once: strip outer whitespace, lowercase, remove leading whole-word the followed by whitespace, remove all whitespace, remove one final s.",
    "distance": "Unrestricted Damerau-Levenshtein, unit insertion/deletion/substitution/adjacent transposition, including mixed edits.",
    "allowance": "Raw Unicode codepoints: lengths1-4=>0,5-7=>1,8=>2.",
    "raw_length_limit": 8,
    "target_tier": "deepcut",
    "source": "official only",
    "coverage": "Count a prompt once if any indexed Deep-cut target matches.",
    "compact": "Raw input is lowercase and contains no whitespace.",
    "ideal_normalization": "Allow case, The and whitespace; ignored characters count toward raw length. Padding behavior is conditional, not live verified.",
    "aliases": "No inferred aliases.",
    "index_scope": "All normalized Deep-cut targets, with no target-length truncation. This preserves Unicode lowercase expansions.",
}
REQUIRED_FILES = {
    "data/index/targets.bin", "data/index/memberships.bin",
    "data/index/questions.json", "data/index/metadata.json",
    "data/coverage-cache.sqlite", "results/best.json",
}
_LEADING_THE = re.compile(r"^the\s+")
_WHITESPACE = re.compile(r"\s+")


class DataError(ValueError):
    """Published data does not satisfy its declared format or identity."""


def require(condition, message):
    if not condition:
        raise DataError(message)


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def normalize(raw):
    """Normalize an original input once; terminal-s removal is not idempotent."""
    core = _LEADING_THE.sub("", raw.strip().lower(), count=1)
    core = _WHITESPACE.sub("", core)
    return core[:-1] if core.endswith("s") else core


def query_contract(raw, profile="compact"):
    if not isinstance(raw, str) or not raw.strip() or not 1 <= len(raw) <= 8:
        raise ValueError("A guess must contain 1-8 Unicode characters and cannot be whitespace only.")
    if profile not in ("compact", "ideal_normalization"):
        raise ValueError("Unknown input profile.")
    if profile == "compact" and (raw != raw.lower() or any(c.isspace() for c in raw)):
        raise ValueError("Compact guesses must be lowercase without whitespace; use --profile ideal_normalization for case or padding.")
    return normalize(raw), 0 if len(raw) <= 4 else 1 if len(raw) <= 7 else 2


def prompt_ids(mask):
    while mask:
        bit = mask & -mask
        yield bit.bit_length() - 1
        mask ^= bit


def index_identity(metadata):
    payload = {name: metadata[name] for name in ("source_sha256", "model_version", "rules", "files")}
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


class Dataset:
    """Validated, read-only view of the published index and historical cache."""

    def __init__(self, root=None):
        self.root = Path(root or Path(__file__).resolve().parent).resolve()
        self.db = None
        self.targets = self.memberships = None
        self._target_file = self._membership_file = None
        try:
            self.manifest = read_json(self.root / "data/manifest.json")
            require(self.manifest.get("format_version") == 1, "Unsupported publication manifest version.")
            files = self.manifest.get("files", {})
            require(REQUIRED_FILES <= set(files), "Publication manifest is missing a required data file.")
            for relative, record in files.items():
                path = (self.root / relative).resolve()
                require(not Path(relative).is_absolute() and path.is_relative_to(self.root), "Manifest path leaves the repository.")
                require(path.is_file(), f"Missing published file: {relative}")
                require(path.stat().st_size == record["bytes"], f"File size mismatch: {relative}")
                require(sha256(path) == record["sha256"], f"SHA256 mismatch: {relative}")
            self.metadata = read_json(self.root / "data/index/metadata.json")
            require(self.metadata.get("status") == "complete", "The index is incomplete.")
            require(self.metadata.get("model_version") == MODEL_VERSION, "Unsupported index model.")
            require(self.metadata.get("rules") == RULES, "Index rules differ from this implementation.")
            for name in ("source_sha256", "model_version", "index_identity"):
                require(self.manifest.get(name) == self.metadata.get(name), f"Manifest/index {name} mismatch.")
            require(index_identity(self.metadata) == self.metadata["index_identity"], "Invalid index identity.")
            require(set(self.metadata["files"]) == {"targets.bin", "memberships.bin", "questions.json"}, "Unexpected index file map.")
            for name, record in self.metadata["files"].items():
                require(record == files[f"data/index/{name}"], f"Index/publication file record mismatch: {name}")
            self.prompt_count = self.metadata["prompt_count"]
            self.target_count = self.metadata["target_count"]
            require(type(self.prompt_count) is int and 1 <= self.prompt_count <= 65535, "Invalid prompt count.")
            require(type(self.target_count) is int and self.target_count >= 0, "Invalid target count.")
            self.mask_bytes = (self.prompt_count + 7) // 8
            self.questions = read_json(self.root / "data/index/questions.json")
            require(isinstance(self.questions, list) and len(self.questions) == self.prompt_count, "Wrong question count.")
            require(all(type(row.get("qid")) is int for row in self.questions), "Question IDs must be integers.")
            require([row.get("qid") for row in self.questions] == list(range(self.prompt_count)), "Question IDs must be contiguous and ordered.")
            self._load_binary_index()
            cache = self.root / "data/coverage-cache.sqlite"
            self.db = sqlite3.connect(cache.as_uri() + "?mode=ro", uri=True)
            self.db.row_factory = sqlite3.Row
            self.db.execute("PRAGMA query_only=ON")
            self.db.execute("BEGIN")
            cache_metadata = {row["key"]: json.loads(row["value"]) for row in self.db.execute("SELECT * FROM metadata")}
            expected = {"model_version": MODEL_VERSION, "rules": RULES,
                "source_sha256": self.metadata["source_sha256"], "index_identity": self.metadata["index_identity"],
                "prompt_count": self.prompt_count, "max_raw_length": 8,
                "engine_sha256": HISTORICAL_ENGINE_SHA256}
            require(cache_metadata == expected, "Cache metadata differs from the published source, index, model, or historical scorer.")
        except Exception:
            self.close()
            raise

    def _load_binary_index(self):
        self._target_file = (self.root / "data/index/targets.bin").open("rb")
        self._membership_file = (self.root / "data/index/memberships.bin").open("rb")
        require(self._target_file.seek(0, 2) >= 12, "Truncated target header.")
        require(self._membership_file.seek(0, 2) >= 16, "Truncated membership header.")
        self._target_file.seek(0)
        self._membership_file.seek(0)
        self.targets = mmap.mmap(self._target_file.fileno(), 0, access=mmap.ACCESS_READ)
        self.memberships = mmap.mmap(self._membership_file.fileno(), 0, access=mmap.ACCESS_READ)
        a, b = self.targets, self.memberships
        require(a[:8] == b"KRDCI001" and b[:8] == b"KRDCP001", "Wrong binary format magic.")
        require(struct.unpack_from("<I", a, 8)[0] == self.target_count, "Target header count mismatch.")
        require(struct.unpack_from("<II", b, 8) == (self.target_count, self.prompt_count), "Membership header count mismatch.")
        self.target_offsets = array("Q")
        self.member_offsets = array("Q")
        self.by_length = defaultdict(lambda: array("I"))
        ap, bp, postings, previous = 12, 16, 0, None
        for tid in range(self.target_count):
            require(ap + 2 <= len(a), "Truncated target record.")
            size = struct.unpack_from("<H", a, ap)[0]
            self.target_offsets.append(ap)
            ap += 2
            require(ap + size <= len(a), "Truncated target text.")
            target = a[ap:ap + size].decode("utf-8")
            ap += size
            require(previous is None or previous < target, "Targets must be unique and lexicographically ordered.")
            require(target.lower() == target and not any(c.isspace() for c in target), "Target is not a lowercase whitespace-free normalized string.")
            previous = target
            self.by_length[len(target)].append(tid)
            require(bp + 2 <= len(b), "Truncated membership record.")
            self.member_offsets.append(bp)
            count = struct.unpack_from("<H", b, bp)[0]
            bp += 2
            require(count > 0, "Indexed target has no prompt membership.")
            require(bp + count * 2 <= len(b), "Truncated prompt postings.")
            last = -1
            for (qid,) in struct.iter_unpack("<H", b[bp:bp + count * 2]):
                require(last < qid < self.prompt_count, "Invalid, duplicate, or unordered prompt ID.")
                last = qid
            bp += count * 2
            postings += count
        require(ap == len(a) and bp == len(b), "Trailing binary data.")
        require(postings == self.metadata["target_prompt_memberships"], "Membership total mismatch.")
        self.membership_count = postings

    def target(self, tid):
        offset = self.target_offsets[tid]
        size = struct.unpack_from("<H", self.targets, offset)[0]
        return self.targets[offset + 2:offset + 2 + size].decode("utf-8")

    def postings(self, tid):
        offset = self.member_offsets[tid]
        count = struct.unpack_from("<H", self.memberships, offset)[0]
        return [qid for (qid,) in struct.iter_unpack("<H", self.memberships[offset + 2:offset + 2 + count * 2])]

    def _validate_cache_row(self, row):
        core, budget = query_contract(row["raw"], row["profile"])
        require(row["core"] == core and row["budget"] == budget, "Cache input normalization or allowance mismatch.")
        mask_bytes = row["mask"]
        require(isinstance(mask_bytes, bytes) and len(mask_bytes) == self.mask_bytes, "Wrong cache mask length.")
        mask = int.from_bytes(mask_bytes, "little")
        require(mask.bit_length() <= self.prompt_count, "Cache mask contains an invalid prompt ID.")
        require(mask.bit_count() == row["coverage_count"], "Cache coverage count differs from its mask.")
        count = row["matched_target_count"]
        require(type(count) is int and 0 <= count <= self.target_count, "Invalid cached target count.")
        require(bool(mask) == bool(count), "Cache mask/target count emptiness mismatch.")
        return mask

    def verify(self):
        profiles = Counter()
        for row in self.db.execute("SELECT * FROM queries"):
            self._validate_cache_row(row)
            profiles[row["profile"]] += 1
        integrity = [row[0] for row in self.db.execute("PRAGMA integrity_check")]
        require(integrity == ["ok"], "SQLite integrity check failed.")
        return {"status": "passed", "verified_files": len(self.manifest["files"]),
            "source_sha256": self.metadata["source_sha256"], "index_identity": self.metadata["index_identity"],
            "model_version": MODEL_VERSION, "prompt_count": self.prompt_count,
            "normalized_targets": self.target_count, "target_prompt_memberships": self.membership_count,
            "cached_inputs": sum(profiles.values()), "cached_profiles": dict(profiles),
            "scope": "File hashes, model identity, complete binary structure, SQLite integrity, and cache row/mask consistency. This does not independently rescore every cached input or prove global optimality."}

    def score(self, raw, profile="compact", *, matches=False, qid=None, limit=20):
        core, budget = query_contract(raw, profile)
        if qid is not None and not 0 <= qid < self.prompt_count:
            raise ValueError(f"qid must be between 0 and {self.prompt_count - 1}.")
        if limit < 0:
            raise ValueError("Evidence limit cannot be negative.")
        evidence_requested = matches or qid is not None
        row = self.db.execute("SELECT * FROM queries WHERE raw=? AND profile=?", (raw, profile)).fetchone()
        cache_kind = "exact" if row is not None else None
        if row is None:
            row = self.db.execute("SELECT * FROM queries WHERE core=? AND budget=? ORDER BY profile,raw LIMIT 1", (core, budget)).fetchone()
            if row is not None:
                cache_kind = "equivalent_core_and_budget"
        cached_mask = self._validate_cache_row(row) if row is not None else None
        if row is not None:
            require(row["core"] == core and row["budget"] == budget, "Cached query identity mismatch.")
        evidence = []
        evidence_count = 0
        if row is None or evidence_requested:
            try:
                from rapidfuzz.distance import DamerauLevenshtein
            except ImportError as error:
                raise RuntimeError("Uncached guesses and match evidence require RapidFuzz. Run: python -m pip install -r requirements.txt") from error
            mask, target_count = 0, 0
            for length in range(max(0, len(core) - budget), len(core) + budget + 1):
                for tid in self.by_length.get(length, ()):
                    target = self.target(tid)
                    distance = DamerauLevenshtein.distance(core, target, score_cutoff=budget)
                    if distance > budget:
                        continue
                    ids = self.postings(tid)
                    target_count += 1
                    for prompt in ids:
                        mask |= 1 << prompt
                    if evidence_requested and (qid is None or qid in ids):
                        evidence_count += 1
                        if len(evidence) < limit:
                            evidence.append({"target_id": tid, "normalized_target": target,
                                             "edit_distance": distance, "prompt_ids": ids})
            if row is not None:
                require(mask == cached_mask and target_count == row["matched_target_count"], "Independent full-index score differs from the historical cache.")
        else:
            mask, target_count = cached_mask, row["matched_target_count"]
        result = {"raw": raw, "profile": profile, "normalized_core": core,
            "typed_length": len(raw), "edit_allowance": budget,
            "coverage_count": mask.bit_count(), "prompt_count": self.prompt_count,
            "prompt_ids": list(prompt_ids(mask)), "matched_normalized_targets": target_count,
            "cache_match": cache_kind,
            "scoring_method": "rapidfuzz_unrestricted_damerau" if row is None or evidence_requested else "verified_historical_cache",
            "cache_written": False}
        if profile == "ideal_normalization":
            result["profile_note"] = "Conditional padding/case interpretation; padding behavior was not verified in the live game."
        if evidence_requested:
            result.update({"matches": evidence, "matching_evidence_targets": evidence_count,
                "evidence_truncated": evidence_count > len(evidence),
                "evidence_scope": "Normalized indexed targets, not original spellings or hidden aliases. qid filters evidence only; coverage remains global."})
            if qid is not None:
                result["evidence_question"] = self.questions[qid]
        return result

    def close(self):
        for name in ("db", "targets", "memberships", "_target_file", "_membership_file"):
            resource = getattr(self, name, None)
            if resource is not None:
                resource.close()
                setattr(self, name, None)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent, help="Repository/data root (default: location of this script).")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("summary", help="Print the published best-found results.")
    commands.add_parser("verify", help="Verify file hashes, model identity, binary structure and cache consistency.")
    score = commands.add_parser("score", help="Score one or more guesses across the historical dataset.")
    score.add_argument("--guess", action="append", required=True)
    score.add_argument("--profile", choices=("compact", "ideal_normalization"), default="compact")
    score.add_argument("--matches", action="store_true", help="Independently rescore and include normalized match evidence.")
    score.add_argument("--qid", type=int, help="Include match evidence for this prompt ID; global counts are unchanged.")
    score.add_argument("--limit", type=int, default=20, help="Maximum evidence records per guess; scoring is never truncated.")
    args = parser.parse_args(argv)
    started = time.perf_counter()
    try:
        with Dataset(args.root) as data:
            if args.command == "summary":
                result = read_json(data.root / "results/best.json")
            elif args.command == "verify":
                result = data.verify()
                result["elapsed_seconds"] = time.perf_counter() - started
            else:
                guesses = [data.score(raw, args.profile, matches=args.matches, qid=args.qid, limit=args.limit) for raw in args.guess]
                union, prefixes = 0, []
                for guess in guesses:
                    old = union
                    union |= sum(1 << q for q in guess["prompt_ids"])
                    prefixes.append({"raw": guess["raw"], "additional_coverage": (union & ~old).bit_count(),
                                     "cumulative_coverage": union.bit_count()})
                result = {"model_version": MODEL_VERSION, "profile": args.profile,
                    "objective": "Potential Deep-cut coverage over the archived historical prompts.",
                    "guesses": guesses, "sequence_in_supplied_order": prefixes,
                    "union_coverage": union.bit_count(), "prompt_count": data.prompt_count,
                    "union_prompt_ids": list(prompt_ids(union)), "elapsed_seconds": time.perf_counter() - started,
                    "cache_written": False}
        print(json.dumps(result, ensure_ascii=True, indent=2))
        return 0
    except (DataError, ValueError, OSError, KeyError, TypeError, sqlite3.Error, RuntimeError) as error:
        parser.exit(2, f"error: {error}\n")


if __name__ == "__main__":
    sys.exit(main())
