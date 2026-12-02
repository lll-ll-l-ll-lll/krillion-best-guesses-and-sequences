"""Synthetic contract tests; no large data files or network access required."""
from __future__ import annotations

from contextlib import closing, redirect_stdout
import io
import json
from pathlib import Path
import sqlite3
import struct
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import krillion


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=True, indent=2) + "\n", encoding="utf-8")


def restamp(root):
    """Keep hashes valid while intentionally testing deeper format errors."""
    meta_path = root / "data/index/metadata.json"
    metadata = krillion.read_json(meta_path)
    metadata["files"] = {name: {"bytes": (root / "data/index" / name).stat().st_size,
                                "sha256": krillion.sha256(root / "data/index" / name)}
                         for name in ("targets.bin", "memberships.bin", "questions.json")}
    metadata["index_identity"] = krillion.index_identity(metadata)
    write_json(meta_path, metadata)
    with closing(sqlite3.connect(root / "data/coverage-cache.sqlite")) as db, db:
        db.execute("UPDATE metadata SET value=? WHERE key='index_identity'", (json.dumps(metadata["index_identity"]),))
    manifest = {"format_version": 1, "model_version": krillion.MODEL_VERSION,
                "source_sha256": metadata["source_sha256"], "index_identity": metadata["index_identity"],
                "files": {name: {"bytes": (root / name).stat().st_size,
                                  "sha256": krillion.sha256(root / name)}
                          for name in sorted(krillion.REQUIRED_FILES)}}
    write_json(root / "data/manifest.json", manifest)


def make_fixture(root):
    index = root / "data/index"
    index.mkdir(parents=True)
    targets = {"": [2], "abc": [0], "glas": [1], "i\u0307": [2], "jame": [0], "mara": [0, 1], "mari": [2]}
    with (index / "targets.bin").open("wb") as tf, (index / "memberships.bin").open("wb") as mf:
        tf.write(b"KRDCI001" + struct.pack("<I", len(targets)))
        mf.write(b"KRDCP001" + struct.pack("<II", len(targets), 3))
        for text, ids in sorted(targets.items()):
            encoded = text.encode("utf-8")
            tf.write(struct.pack("<H", len(encoded)) + encoded)
            mf.write(struct.pack("<H", len(ids)) + struct.pack("<" + "H" * len(ids), *ids))
    write_json(index / "questions.json", [{"qid": q, "prompt": f"Question {q}"} for q in range(3)])
    metadata = {"status": "complete", "model_version": krillion.MODEL_VERSION, "rules": krillion.RULES,
        "source_sha256": "1" * 64, "target_count": len(targets), "prompt_count": 3,
        "target_prompt_memberships": sum(map(len, targets.values())), "files": {}, "index_identity": "pending"}
    write_json(index / "metadata.json", metadata)
    write_json(root / "results/best.json", {"single": {"guess": "maras", "coverage": 3}})
    with closing(sqlite3.connect(root / "data/coverage-cache.sqlite")) as db, db:
        db.executescript("""
            CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE queries (raw TEXT NOT NULL,profile TEXT NOT NULL,core TEXT NOT NULL,
                budget INTEGER NOT NULL,mask BLOB NOT NULL,coverage_count INTEGER NOT NULL,
                matched_target_count INTEGER NOT NULL,compute_seconds REAL NOT NULL,
                native_seconds REAL NOT NULL,created_utc TEXT NOT NULL,PRIMARY KEY(raw,profile));
            CREATE INDEX query_equivalence ON queries(core,budget);
        """)
        identity = {"model_version": krillion.MODEL_VERSION, "rules": krillion.RULES,
            "source_sha256": metadata["source_sha256"], "index_identity": "pending",
            "prompt_count": 3, "max_raw_length": 8, "engine_sha256": krillion.HISTORICAL_ENGINE_SHA256}
        db.executemany("INSERT INTO metadata VALUES (?,?)", [(k, json.dumps(v)) for k, v in identity.items()])
        db.execute("INSERT INTO queries VALUES (?,?,?,?,?,?,?,?,?,?)", ("maras", "compact", "mara", 1, b"\x07", 3, 2, 0.0, 0.0, "fixture"))
    restamp(root)


class QueryContractTests(unittest.TestCase):
    def test_normalizes_once(self):
        self.assertEqual(krillion.normalize("  The Ja mes "), "jame")
        self.assertEqual(krillion.normalize("glass"), "glas")
        self.assertEqual(krillion.normalize("The The James"), "thejame")
        self.assertEqual(krillion.normalize("theory"), "theory")

    def test_raw_length_budget_precedes_normalization(self):
        self.assertEqual(krillion.query_contract("mara"), ("mara", 0))
        self.assertEqual(krillion.query_contract("maras"), ("mara", 1))
        self.assertEqual(krillion.query_contract("marings"), ("maring", 1))
        self.assertEqual(krillion.query_contract("marlings"), ("marling", 2))
        self.assertEqual(krillion.query_contract("c     as", "ideal_normalization"), ("ca", 2))

    def test_invalid_raw_and_profiles(self):
        for raw in ("", " ", "123456789", None):
            with self.assertRaises(ValueError):
                krillion.query_contract(raw)
        for raw in ("James", "ma ra"):
            with self.assertRaises(ValueError):
                krillion.query_contract(raw)
        with self.assertRaises(ValueError):
            krillion.query_contract("mara", "unknown")

    def test_unicode_typed_codepoints_and_lowercase_expansion(self):
        self.assertEqual(krillion.query_contract("😀"), ("😀", 0))
        self.assertEqual(krillion.query_contract("İ", "ideal_normalization"), ("i\u0307", 0))


class DatasetTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        make_fixture(self.root)

    def tearDown(self):
        self.temporary.cleanup()

    def update_cache(self, sql, values=()):
        with closing(sqlite3.connect(self.root / "data/coverage-cache.sqlite")) as db, db:
            db.execute(sql, values)
        restamp(self.root)

    def test_verifies_complete_fixture(self):
        with krillion.Dataset(self.root) as data:
            result = data.verify()
            self.assertEqual(result["status"], "passed")
            self.assertEqual(result["cached_inputs"], 1)
            self.assertEqual(result["target_prompt_memberships"], 8)

    def test_exact_and_equivalent_cache_reuse_and_budget_separation(self):
        with krillion.Dataset(self.root) as data:
            self.assertEqual(data.score("maras")["cache_match"], "exact")
            alias = data.score("mara ", "ideal_normalization")
            self.assertEqual(alias["cache_match"], "equivalent_core_and_budget")
            self.assertEqual(alias["coverage_count"], 3)
            exact = data.score("mara")
            self.assertIsNone(exact["cache_match"])
            self.assertEqual(exact["prompt_ids"], [0, 1])
            self.assertEqual(exact["matched_normalized_targets"], 1)

    def test_unrestricted_damerau_instead_of_osa(self):
        from rapidfuzz.distance import DamerauLevenshtein, OSA
        self.assertEqual(DamerauLevenshtein.distance("ca", "abc"), 2)
        self.assertEqual(OSA.distance("ca", "abc"), 3)
        with krillion.Dataset(self.root) as data:
            result = data.score("c     as", "ideal_normalization", matches=True)
        matches = {row["normalized_target"]: row["edit_distance"] for row in result["matches"]}
        self.assertEqual(matches["abc"], 2)

    def test_unicode_target_not_truncated_by_raw_length(self):
        with krillion.Dataset(self.root) as data:
            result = data.score("İ", "ideal_normalization", matches=True)
        self.assertEqual(result["prompt_ids"], [2])
        self.assertEqual(result["matches"][0]["normalized_target"], "i\u0307")

    def test_evidence_filter_and_limit_do_not_change_global_coverage(self):
        with krillion.Dataset(self.root) as data:
            result = data.score("maras", qid=2, limit=0)
        self.assertEqual(result["coverage_count"], 3)
        self.assertEqual(result["matches"], [])
        self.assertTrue(result["evidence_truncated"])
        self.assertEqual(result["matching_evidence_targets"], 1)

    def test_cache_is_read_only_and_unchanged(self):
        path = self.root / "data/coverage-cache.sqlite"
        before = krillion.sha256(path)
        with krillion.Dataset(self.root) as data:
            data.score("maras", matches=True)
            data.score("mara")
            with self.assertRaises(sqlite3.OperationalError):
                data.db.execute("DELETE FROM queries")
        self.assertEqual(krillion.sha256(path), before)

    def test_invalid_qid_and_evidence_limit(self):
        with krillion.Dataset(self.root) as data:
            for qid in (-1, 3):
                with self.assertRaises(ValueError):
                    data.score("maras", qid=qid)
            with self.assertRaises(ValueError):
                data.score("maras", limit=-1)

    def test_invalid_mask_padding_and_popcount_rejected(self):
        self.update_cache("UPDATE queries SET mask=?,coverage_count=1", (b"\x08",))
        with krillion.Dataset(self.root) as data:
            with self.assertRaisesRegex(krillion.DataError, "invalid prompt ID"):
                data.score("maras")
        self.update_cache("UPDATE queries SET mask=?,coverage_count=2", (b"\x07",))
        with krillion.Dataset(self.root) as data:
            with self.assertRaisesRegex(krillion.DataError, "coverage count"):
                data.verify()

    def test_wrong_cache_metadata_rejected(self):
        self.update_cache("UPDATE metadata SET value=? WHERE key='model_version'", (json.dumps("wrong-model"),))
        with self.assertRaisesRegex(krillion.DataError, "Cache metadata"):
            krillion.Dataset(self.root)

    def test_wrong_cached_core_rejected(self):
        self.update_cache("UPDATE queries SET core='wrong'")
        with krillion.Dataset(self.root) as data:
            with self.assertRaisesRegex(krillion.DataError, "normalization"):
                data.score("maras")

    def test_binary_trailing_bytes_rejected(self):
        for name in ("targets.bin", "memberships.bin"):
            with self.subTest(name=name):
                path = self.root / "data/index" / name
                original = path.read_bytes()
                path.write_bytes(original + b"\0")
                restamp(self.root)
                with self.assertRaisesRegex(krillion.DataError, "Trailing binary data"):
                    krillion.Dataset(self.root)
                path.write_bytes(original)
                restamp(self.root)

    def test_truncated_and_invalid_postings_rejected(self):
        path = self.root / "data/index/memberships.bin"
        original = path.read_bytes()
        path.write_bytes(original[:-1])
        restamp(self.root)
        with self.assertRaisesRegex(krillion.DataError, "Truncated prompt postings"):
            krillion.Dataset(self.root)
        changed = bytearray(original)
        struct.pack_into("<H", changed, 18, 3)
        path.write_bytes(changed)
        restamp(self.root)
        with self.assertRaisesRegex(krillion.DataError, "Invalid, duplicate"):
            krillion.Dataset(self.root)

    def test_hash_tampering_and_path_escape_rejected(self):
        path = self.root / "results/best.json"
        path.write_text("{}", encoding="utf-8")
        with self.assertRaisesRegex(krillion.DataError, "File size mismatch"):
            krillion.Dataset(self.root)
        restamp(self.root)
        manifest = krillion.read_json(self.root / "data/manifest.json")
        manifest["files"]["../outside"] = {"sha256": "0" * 64, "bytes": 0}
        write_json(self.root / "data/manifest.json", manifest)
        with self.assertRaisesRegex(krillion.DataError, "leaves the repository"):
            krillion.Dataset(self.root)

    def test_cli_supplied_sequence_counts_union_once(self):
        captured = io.StringIO()
        with redirect_stdout(captured):
            code = krillion.main(["--root", str(self.root), "score", "--guess", "mara", "--guess", "maras", "--guess", "maras"])
        result = json.loads(captured.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(result["union_coverage"], 3)
        self.assertEqual([row["additional_coverage"] for row in result["sequence_in_supplied_order"]], [2, 1, 0])


if __name__ == "__main__":
    unittest.main()
