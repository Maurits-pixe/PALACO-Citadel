"""v28.6 immutable wire handoff, exact pins and bounded decoding."""
import hashlib
import unittest
from unittest.mock import patch

import test_visitcard_v281_historical_custody_source_replay as prior
import visitcard_v286_immutable_custody_handoff as candidate


def pin(raw):
    return hashlib.sha256(raw).hexdigest()


class WireTests(unittest.TestCase):
    def test_exact_types_roundtrip(self):
        config = {"a": [1, True, None, -0.0, "é😀", b"\x00\xff"],
                  "b": (b"x",), "c": {"name", b"name"}, "d": frozenset({"z"})}
        raw, digest = candidate.create_handoff(config)
        restored = candidate._decode(raw)
        self.assertEqual(restored, config)
        self.assertEqual(restored["a"][3].hex(), "-0x0.0p+0")
        for key in config:
            self.assertIs(type(restored[key]), type(config[key]))
        self.assertEqual(digest, pin(raw))
        self.assertEqual(candidate.create_handoff(restored), (raw, digest))

    def test_set_order_is_canonical(self):
        a = {"r": set(["b", "a", b"a"])}
        b = {"r": set([b"a", "a", "b"])}
        self.assertEqual(candidate.create_handoff(a), candidate.create_handoff(b))

    def test_duplicate_dict_and_set_refused(self):
        for node in (["d", [["x", ["n"]], ["x", ["n"]]]],
                     ["d", [["x", ["e", [["s", "a"], ["s", "a"]]]]]]):
            with self.assertRaises(ValueError):
                candidate._decode(candidate._canonical([candidate.FORMAT, node]))

    def test_noncanonical_representations_refused(self):
        for node in (["i", "01"], ["i", "+1"], ["y", "AA"], ["f", "0x0p+0"],
                     ["b", "true"], ["s", "\ud800"]):
            with self.subTest(tag=node[0]):
                with self.assertRaises(ValueError):
                    raw = candidate._canonical([candidate.FORMAT, ["d", [["x", node]]]])
                    candidate._decode(raw)

    def test_json_numbers_objects_and_noncanonical_whitespace_refused(self):
        raw, _ = candidate.create_handoff({"a": 1})
        for bad in (b" " + raw, b'["x",{}]', b'["x",1]', b'["x",NaN]'):
            with self.assertRaises(ValueError):
                candidate._decode(bad)

    def test_depth_and_token_preflight(self):
        with patch.object(candidate, "MAX_WIRE_DEPTH", 2):
            with self.assertRaises(candidate.CaptureLimit):
                candidate._preflight(b"[[[]]]")
        with patch.object(candidate, "MAX_WIRE_TOKENS", 2):
            with self.assertRaises(candidate.CaptureLimit):
                candidate._preflight(b'["a","b"]')
        candidate._preflight(b'["[\\\"{}]"]')


class ImmutableHandoffTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.HistoricalCustodySourceReplayTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def package(self, args=None):
        config = dict(self.f.params() if args is None else args)
        config.pop("db")
        return candidate.create_handoff(config)

    def verify(self, raw, digest):
        return candidate.verify_in_transaction(db=self.f.f.db, raw=raw,
                                               expected_sha256=digest)

    def test_genuine_historical_replay(self):
        raw, digest = self.package()
        self.assertEqual(self.verify(raw, digest), (True, candidate.PASS))
        self.f.upstream.assert_called_once()

    def test_mutation_after_handoff_isolated(self):
        args = self.f.params()
        raw, digest = self.package(args)
        args["history"].clear()
        args["keys_a"].clear()
        self.assertEqual(self.verify(raw, digest), (True, candidate.PASS))

    def test_bad_pin_refused_before_decode(self):
        raw, digest = self.package()
        with patch.object(candidate, "_decode") as decoder:
            self.assertEqual(self.verify(raw + b" ", digest),
                             (False, "CUSTODY_HANDOFF_PIN_DIVERGENCE"))
            decoder.assert_not_called()

    def test_repinning_noncanonical_bytes_still_refused(self):
        raw, _ = self.package()
        raw = b" " + raw
        with patch.object(candidate, "verify_consistent") as upstream:
            self.assertEqual(self.verify(raw, pin(raw)),
                             (False, "INVALID_IMMUTABLE_CUSTODY_HANDOFF"))
            upstream.assert_not_called()

    def test_wire_type_and_byte_limit(self):
        raw, digest = self.package()
        self.assertEqual(self.verify(bytearray(raw), digest),
                         (False, "INVALID_IMMUTABLE_CUSTODY_HANDOFF"))
        with patch.object(candidate, "MAX_WIRE_BYTES", len(raw)-1):
            self.assertEqual(self.verify(raw, digest), (False, "CUSTODY_HANDOFF_LIMIT"))

    def test_signed_false_prefix_still_refused(self):
        h = [self.f.make_pair(1, checkpoint_history_sha256="f"*64), self.f.history[1]]
        raw, digest = self.package(self.f.params(h))
        self.assertEqual(self.verify(raw, digest),
                         (False, "CUSTODY_HISTORICAL_SOURCE_DIVERGENCE"))

    def test_upstream_refusal_and_transaction_boundary(self):
        raw, digest = self.package()
        self.f.upstream.return_value = (False, "SOURCE_REFUSED")
        self.assertEqual(self.verify(raw, digest), (False, "SOURCE_REFUSED"))
        self.f.f.db.rollback()
        self.assertFalse(self.verify(raw, digest)[0])
        self.assertEqual(candidate.inspect(db=self.f.f.db, raw=raw,
                         expected_sha256=digest), (False, "SOURCE_REFUSED"))
        self.assertFalse(self.f.f.db.in_transaction)
        self.assertFalse(candidate.execution_permitted())
