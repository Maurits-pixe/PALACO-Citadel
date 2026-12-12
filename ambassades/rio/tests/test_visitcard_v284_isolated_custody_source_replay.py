"""v28.4 immutable capture and caller mutation isolation."""
import unittest
from unittest.mock import patch

import test_visitcard_v281_historical_custody_source_replay as prior
import visitcard_v284_isolated_custody_source_replay as candidate
from visitcard_v283_bounded_custody_source_replay import verify_in_transaction as baseline


class CaptureTests(unittest.TestCase):
    def test_roundtrip_exact_container_types(self):
        original = {"a": [1, True, None, 1.5, "é"], "b": (b"x",),
                    "c": {"name"}, "d": frozenset({b"key"})}
        captured = candidate._freeze(original)
        restored = candidate._thaw(captured)
        self.assertEqual(restored, original)
        for key in original:
            self.assertIs(type(restored[key]), type(original[key]))
        self.assertIsNot(restored["a"], original["a"])

    def test_snapshot_and_reconstructions_are_separate(self):
        shared = {"x": [1]}
        original = {"a": shared, "b": shared}
        frozen = candidate._freeze(original)
        shared["x"].append(2)
        first = candidate._thaw(frozen)
        first["a"]["x"].append(3)
        self.assertEqual(first["b"]["x"], [1])
        self.assertEqual(candidate._thaw(frozen), {"a": {"x": [1]}, "b": {"x": [1]}})
        with self.assertRaises(TypeError):
            frozen[0] = "changed"

    def test_refuse_subclass_without_copy_hooks(self):
        class Hostile(dict):
            def __deepcopy__(self, memo):
                raise AssertionError("copy hook called")
            def items(self):
                raise AssertionError("items hook called")
        with self.assertRaises(ValueError):
            candidate._freeze({"bad": Hostile()})

    def test_refuse_noncanonical_types(self):
        for bad in (bytearray(b"x"), object(), {1: "x"}, {1}, float("inf"),
                    float("nan"), "\ud800"):
            with self.subTest(kind=type(bad)):
                with self.assertRaises(ValueError):
                    candidate._freeze({"bad": bad})

    def test_cycle_and_depth_refusal(self):
        cycle = []
        cycle.append(cycle)
        deep = []
        for _ in range(candidate.MAX_CAPTURE_DEPTH + 1):
            deep = [deep]
        for bad in (cycle, deep):
            with self.assertRaises(candidate.CaptureLimit):
                candidate._freeze({"bad": bad})

    def test_repeated_reference_charged_every_time(self):
        shared = ["1234"]
        with patch.object(candidate, "MAX_CAPTURE_SCALAR_BYTES", 8):
            with self.assertRaises(candidate.CaptureLimit):
                candidate._freeze({"a": shared, "b": shared})

    def test_node_and_container_limits(self):
        with patch.object(candidate, "MAX_CAPTURE_NODES", 3):
            with self.assertRaises(candidate.CaptureLimit):
                candidate._freeze({"a": [1, 2]})
        with patch.object(candidate, "MAX_CONTAINER", 2):
            with self.assertRaises(candidate.CaptureLimit):
                candidate._freeze({"a": [1, 2, 3]})

    def test_scalar_limits(self):
        for bad in ("x" * (candidate.MAX_STRING_CHARS + 1),
                    b"x" * (candidate.MAX_BYTES_VALUE + 1),
                    1 << candidate.MAX_INTEGER_BITS):
            with self.assertRaises(candidate.CaptureLimit):
                candidate._freeze({"bad": bad})


class IsolatedCustodyTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.HistoricalCustodySourceReplayTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def test_full_candidate_replay(self):
        self.assertEqual(candidate.verify_in_transaction(**self.f.params()),
                         (True, candidate.PASS))
        self.f.upstream.assert_called_once()

    def test_caller_mutation_after_capture_does_not_change_verification(self):
        args = self.f.params()
        def mutate_original(*, db, **private):
            args["history"][0]["a"]["payload"]["anchor_sha256"] = "f"*64
            args["source_config"]["publication_config"]["receipts"].clear()
            args["keys_a"].clear()
            return baseline(db=db, **private)
        with patch.object(candidate, "verify_bounded", side_effect=mutate_original):
            self.assertEqual(candidate.verify_in_transaction(**args), (True, candidate.PASS))
        self.assertEqual(args["keys_a"], {})
        self.assertEqual(args["source_config"]["publication_config"]["receipts"], [])

    def test_bad_signed_history_remains_refused(self):
        h = [self.f.make_pair(1, checkpoint_history_sha256="f"*64), self.f.history[1]]
        self.assertEqual(candidate.verify_in_transaction(**self.f.params(h)),
                         (False, "CUSTODY_HISTORICAL_SOURCE_DIVERGENCE"))

    def test_nested_config_preflight_before_upstream(self):
        args = self.f.params()
        args["source_config"]["publication_config"]["checkpoint_config"]["succession_config"] = {
            "history": ["x" * (candidate.MAX_STRING_CHARS + 1)]}
        with patch.object(candidate, "verify_bounded") as upstream:
            self.assertEqual(candidate.verify_in_transaction(**args),
                             (False, "CUSTODY_CAPTURE_LIMIT"))
            upstream.assert_not_called()

    def test_invalid_key_type_refused_before_upstream(self):
        args = self.f.params()
        args["keys_a"] = {"x": bytearray(32)}
        with patch.object(candidate, "verify_bounded") as upstream:
            self.assertEqual(candidate.verify_in_transaction(**args),
                             (False, "INVALID_ISOLATED_CUSTODY_SOURCE_REPLAY"))
            upstream.assert_not_called()

    def test_upstream_refusal_and_transaction_cleanup(self):
        args = self.f.params()
        self.f.upstream.return_value = (False, "SOURCE_REFUSED")
        self.assertEqual(candidate.verify_in_transaction(**args), (False, "SOURCE_REFUSED"))
        self.f.f.db.rollback()
        self.assertFalse(candidate.verify_in_transaction(**args)[0])
        self.assertEqual(candidate.inspect(**args), (False, "SOURCE_REFUSED"))
        self.assertFalse(self.f.f.db.in_transaction)
        self.assertFalse(candidate.execution_permitted())
