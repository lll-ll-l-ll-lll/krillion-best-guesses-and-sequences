"""Run fixture-only research tests with an explicit locally compiled scorer.

This adapter sets a test dependency before importing test modules. Original
source bytes and historical identities are not rewritten. No search is run.
"""
import argparse
from pathlib import Path
import sys
import unittest

ORIGINAL = Path(__file__).resolve().parent / 'original/scripts'
sys.path.insert(0, str(ORIGINAL))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native', type=Path, required=True)
    args = parser.parse_args()
    if not args.native.is_file():
        parser.error('--native must point to a locally compiled scorer')
    import global_deepcut_cache
    global_deepcut_cache.NATIVE = args.native.resolve()
    names = ['test_persistent_deepcut_pool', 'test_anchor_score_cache',
             'test_build_promising_followup', 'test_positional_candidate_pilot',
             'test_positional_candidate_scoring', 'test_parallel_promising_batch']
    suite = unittest.defaultTestLoader.loadTestsFromNames(names)
    outcome = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if outcome.wasSuccessful() else 1)


if __name__ == '__main__':
    main()
