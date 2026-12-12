"""Differential and real observer signature tests for v28.2."""
import copy
import unittest
from unittest.mock import patch

import test_visitcard_v281_historical_custody_source_replay as prior
import visitcard_v282_incremental_custody_source_replay as candidate
from visitcard_v281_historical_custody_source_replay import verify_in_transaction as baseline
from visitcard_v278_rotated_publication_custody import subject
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical


class IncrementalPrefixTests(unittest.TestCase):
    def test_exact_canonical_prefixes_and_terminal_hashes(self):
        records = [{"z": "é,]😀", "a": [1, True, None, {"b": 2}]},
                   {"quote": '\\"', "nested": []}, {}, {"n": -1.25}]
        actual = list(candidate._prefix_commitments(records))
        expected = [(_digest(records[:i]), _digest(records[i-1]))
                    for i in range(1, len(records)+1)]
        self.assertEqual(actual, expected)

    def test_each_record_serialized_once_in_prefix_helper(self):
        records = [{"n": i, "text": "é" * 17} for i in range(128)]
        with patch.object(candidate, "_canonical", wraps=_canonical) as encode:
            actual = list(candidate._prefix_commitments(records))
        self.assertEqual(encode.call_count, len(records))
        self.assertEqual(actual[-1][0], _digest(records))
        self.assertEqual(actual[63][0], _digest(records[:64]))

    def test_empty_and_invalid_input(self):
        self.assertEqual(list(candidate._prefix_commitments([])), [])
        with self.assertRaises(ValueError):
            list(candidate._prefix_commitments(tuple()))

    def test_nonfinite_json_refused(self):
        with self.assertRaises(ValueError):
            list(candidate._prefix_commitments([{"n": float("nan")}]))


class IncrementalCustodyTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.HistoricalCustodySourceReplayTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def test_subjects_match_original_builder_exactly(self):
        actual = list(candidate._subjects(identity=self.f.f.identity,
            receipts=self.f.receipts, checkpoints=self.f.checkpoints,
            keys_a=self.f.f.keys_a, keys_b=self.f.f.keys_b))
        for i, (a, b) in enumerate(actual, 1):
            for role, keys, result in (("A", self.f.f.keys_a, a),
                                       ("B", self.f.f.keys_b, b)):
                expected = subject(identity=self.f.f.identity,
                    receipts=self.f.receipts[:i], checkpoints=self.f.checkpoints[:i],
                    observer=role, observer_keys=keys)
                self.assertEqual(_canonical(result), _canonical(expected))

    def test_valid_replay_matches_baseline(self):
        args = self.f.params()
        self.assertTrue(baseline(**args)[0])
        self.assertEqual(candidate.verify_in_transaction(**args), (True, candidate.PASS))

    def test_signed_false_prefix_matches_baseline_refusal(self):
        for field in ("publication_history_sha256", "checkpoint_history_sha256",
                      "publication_end_sha256", "checkpoint_end_sha256", "anchor_sha256"):
            with self.subTest(field=field):
                h = [self.f.make_pair(1, **{field: "f"*64}), self.f.history[1]]
                args = self.f.params(h)
                self.assertFalse(baseline(**args)[0])
                self.assertEqual(candidate.verify_in_transaction(**args), baseline(**args))

    def test_bool_version_matches_baseline_refusal(self):
        h = [self.f.make_pair(1, version=True), self.f.history[1]]
        args = self.f.params(h)
        self.assertFalse(baseline(**args)[0])
        self.assertEqual(candidate.verify_in_transaction(**args), baseline(**args))

    def test_wrong_checkpoint_binding(self):
        src = copy.deepcopy(self.f.source)
        src["publication_config"]["receipts"][0]["payload"]["checkpoint_sha256"] = "f"*64
        args = self.f.params(source=src)
        self.assertFalse(baseline(**args)[0])
        self.assertEqual(candidate.verify_in_transaction(**args), baseline(**args))

    def test_forgery_and_upstream_refusal(self):
        h = copy.deepcopy(self.f.history)
        h[0]["a"]["signatures"]["a1"] = h[0]["a"]["signatures"]["a2"]
        self.assertFalse(candidate.verify_in_transaction(**self.f.params(h))[0])
        self.f.upstream.return_value = (False, "SOURCE_REFUSED")
        self.assertEqual(candidate.verify_in_transaction(**self.f.params()),
                         (False, "SOURCE_REFUSED"))

    def test_limits_and_read_only_boundary(self):
        args = self.f.params()
        oversized = dict(args, history=self.f.history * (candidate.MAX_PREFIXES+1))
        self.assertEqual(candidate.verify_in_transaction(**oversized),
                         (False, "CUSTODY_SOURCE_REPLAY_COUNT_OR_LIMIT"))
        src = copy.deepcopy(self.f.source)
        src["publication_config"]["receipts"][0]["extra"] = "x" * candidate.MAX_SOURCE_BYTES
        self.assertEqual(candidate.verify_in_transaction(**self.f.params(source=src)),
                         (False, "CUSTODY_SOURCE_REPLAY_BYTE_LIMIT"))
        self.f.f.db.rollback()
        self.assertFalse(candidate.verify_in_transaction(**args)[0])
        self.assertEqual(candidate.inspect(**args), (True, candidate.PASS))
        self.assertFalse(self.f.f.db.in_transaction)
        self.assertFalse(candidate.execution_permitted())
