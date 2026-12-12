"""Streaming preflight limits and preservation of v28.2 custody checks."""
import copy
import unittest
from unittest.mock import patch

import test_visitcard_v281_historical_custody_source_replay as prior
import visitcard_v283_bounded_custody_source_replay as candidate
from visitcard_witness_enrollment import _canonical


class BoundedMeasureTests(unittest.TestCase):
    def test_exact_canonical_byte_count(self):
        records = [{"z": "é😀\n\t", "a": [1, True, None, -1.5]},
                   {"quote": '"', "nested": {}}, []]
        self.assertEqual(candidate._measure((records,)),
                         sum(len(_canonical(record)) for record in records))

    def test_exact_byte_boundary(self):
        records = [{"unicode": "é😀"}]
        limit = len(_canonical(records[0]))
        with patch.object(candidate, "MAX_SOURCE_BYTES", limit):
            self.assertEqual(candidate._measure((records,)), limit)
        with patch.object(candidate, "MAX_SOURCE_BYTES", limit - 1):
            with self.assertRaises(candidate.EvidenceLimit):
                candidate._measure((records,))

    def test_aggregate_across_groups(self):
        record = {"x": "a"}
        limit = len(_canonical(record))
        with patch.object(candidate, "MAX_SOURCE_BYTES", limit):
            with self.assertRaises(candidate.EvidenceLimit):
                candidate._measure(([record], [record]))

    def test_depth_and_cycle(self):
        nested = []
        for _ in range(candidate.MAX_DEPTH + 1):
            nested = [nested]
        cyclic = []
        cyclic.append(cyclic)
        for record in (nested, cyclic):
            with self.assertRaises(candidate.EvidenceLimit):
                candidate._measure(([record],))

    def test_node_and_container_budget(self):
        with patch.object(candidate, "MAX_NODES", 3):
            with self.assertRaises(candidate.EvidenceLimit):
                candidate._measure(([{"key": [1, 2]}],))
        with patch.object(candidate, "MAX_CONTAINER", 2):
            with self.assertRaises(candidate.EvidenceLimit):
                candidate._measure(([[1, 2, 3]],))

    def test_scalar_limits(self):
        for record in ("x" * (candidate.MAX_STRING_CHARS + 1),
                       1 << candidate.MAX_INTEGER_BITS):
            with self.assertRaises(candidate.EvidenceLimit):
                candidate._measure(([record],))

    def test_reject_unsupported_json(self):
        for record in ({1: "not a string key"}, (1,), float("inf"),
                       float("nan"), b"raw", "\ud800"):
            with self.assertRaises((ValueError, UnicodeError)):
                candidate._measure(([record],))


class BoundedCustodyTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.HistoricalCustodySourceReplayTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def test_valid_replay_preserves_hold(self):
        self.assertEqual(candidate.verify_in_transaction(**self.f.params()),
                         (True, candidate.PASS))
        self.f.upstream.assert_called_once()

    def test_oversized_source_refused_before_upstream(self):
        src = copy.deepcopy(self.f.source)
        src["publication_config"]["receipts"][0]["extra"] = "x" * (candidate.MAX_STRING_CHARS + 1)
        with patch.object(candidate, "verify_incremental") as upstream:
            self.assertEqual(candidate.verify_in_transaction(**self.f.params(source=src)),
                             (False, "CUSTODY_STREAMING_EVIDENCE_LIMIT"))
            upstream.assert_not_called()

    def test_previous_history_preflight(self):
        args = self.f.params()
        cycle = []
        cycle.append(cycle)
        args["previous_history"] = [cycle]
        with patch.object(candidate, "verify_incremental") as upstream:
            self.assertEqual(candidate.verify_in_transaction(**args),
                             (False, "CUSTODY_STREAMING_EVIDENCE_LIMIT"))
            upstream.assert_not_called()

    def test_separate_observer_preflight(self):
        args = self.f.params()
        args["source_config"]["observer_a"] = {"x": "z" * (candidate.MAX_STRING_CHARS+1)}
        with patch.object(candidate, "verify_incremental") as upstream:
            self.assertEqual(candidate.verify_in_transaction(**args),
                             (False, "CUSTODY_STREAMING_EVIDENCE_LIMIT"))
            upstream.assert_not_called()

    def test_signed_false_prefix_still_refused(self):
        h = [self.f.make_pair(1, checkpoint_history_sha256="f"*64), self.f.history[1]]
        self.assertEqual(candidate.verify_in_transaction(**self.f.params(h)),
                         (False, "CUSTODY_HISTORICAL_SOURCE_DIVERGENCE"))

    def test_upstream_refusal_and_transaction_boundary(self):
        args = self.f.params()
        self.f.upstream.return_value = (False, "SOURCE_REFUSED")
        self.assertEqual(candidate.verify_in_transaction(**args), (False, "SOURCE_REFUSED"))
        self.f.f.db.rollback()
        self.assertFalse(candidate.verify_in_transaction(**args)[0])
        self.assertEqual(candidate.inspect(**args), (False, "SOURCE_REFUSED"))
        self.assertFalse(self.f.f.db.in_transaction)
        self.assertFalse(candidate.execution_permitted())
