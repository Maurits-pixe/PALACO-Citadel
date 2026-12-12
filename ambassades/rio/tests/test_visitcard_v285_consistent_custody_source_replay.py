"""v28.5 consistency guard and explicit concurrent capture limitations."""
import unittest
from unittest.mock import patch

import test_visitcard_v281_historical_custody_source_replay as prior
import visitcard_v285_consistent_custody_source_replay as candidate
from visitcard_v284_isolated_custody_source_replay import _freeze, _thaw
from visitcard_v284_isolated_custody_source_replay import verify_in_transaction as baseline


class CaptureConsistencyTests(unittest.TestCase):
    def test_exact_typed_scalar_comparison(self):
        for a, b in ((True, 1), (False, 0), (1, 1.0), (-0.0, 0.0),
                     ("x", b"x"), ([1], (1,))):
            with self.subTest(a=a, b=b):
                self.assertFalse(candidate._same(_freeze({"x": a}), _freeze({"x": b})))

    def test_stable_capture_and_detached_tree(self):
        config = {"a": [1], "b": {"key": b"x"}}
        frozen = candidate._capture_consistent(config)
        config["a"].append(2)
        self.assertEqual(_thaw(frozen), {"a": [1], "b": {"key": b"x"}})

    def test_set_order_independent_but_type_sensitive(self):
        left = ("set", (("scalar", "a"), ("scalar", b"b")))
        right = ("set", tuple(reversed(left[1])))
        self.assertTrue(candidate._same(left, right))
        self.assertFalse(candidate._same(left, ("frozenset", right[1])))

    def test_dictionary_order_change_refused(self):
        self.assertFalse(candidate._same(_freeze({"a": 1, "b": 2}),
                                         _freeze({"b": 2, "a": 1})))

    def test_aba_limit_is_explicit(self):
        config = {"x": [1]}
        def capture_then_restore(data):
            frozen = _freeze(data)
            data["x"][0] = 2
            data["x"][0] = 1
            return frozen
        with patch.object(candidate, "_freeze", side_effect=capture_then_restore):
            self.assertEqual(_thaw(candidate._capture_consistent(config)), config)

    def test_capture_iterator_failure(self):
        with patch.object(candidate, "_freeze", side_effect=RuntimeError("changed size")):
            with self.assertRaises(candidate.CaptureDivergence):
                candidate._capture_consistent({})


class ConsistentCustodyTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.HistoricalCustodySourceReplayTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def test_stable_complete_replay(self):
        self.assertEqual(candidate.verify_in_transaction(**self.f.params()),
                         (True, candidate.PASS))
        self.f.upstream.assert_called_once()

    def test_mutation_between_captures_refused(self):
        args = self.f.params()
        def mutate_after_first(data):
            frozen = _freeze(data)
            args["keys_a"].clear()
            return frozen
        with patch.object(candidate, "_freeze", side_effect=mutate_after_first), \
                patch.object(candidate, "verify_isolated") as upstream:
            self.assertEqual(candidate.verify_in_transaction(**args),
                             (False, "CUSTODY_CAPTURE_DIVERGENCE"))
            upstream.assert_not_called()

    def test_type_change_between_captures_refused(self):
        args = self.f.params()
        def mutate_after_first(data):
            frozen = _freeze(data)
            data["history"][0]["a"]["payload"]["version"] = True
            return frozen
        with patch.object(candidate, "_freeze", side_effect=mutate_after_first), \
                patch.object(candidate, "verify_isolated") as upstream:
            self.assertEqual(candidate.verify_in_transaction(**args),
                             (False, "CUSTODY_CAPTURE_DIVERGENCE"))
            upstream.assert_not_called()

    def test_after_capture_mutation_isolated(self):
        args = self.f.params()
        def mutate_original(*, db, **private):
            args["history"].clear()
            args["keys_b"].clear()
            return baseline(db=db, **private)
        with patch.object(candidate, "verify_isolated", side_effect=mutate_original):
            self.assertEqual(candidate.verify_in_transaction(**args), (True, candidate.PASS))

    def test_capture_budget_refusal_preserved(self):
        args = self.f.params()
        args["history"].append("x" * 65537)
        with patch.object(candidate, "verify_isolated") as upstream:
            self.assertEqual(candidate.verify_in_transaction(**args),
                             (False, "CUSTODY_CAPTURE_LIMIT"))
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
