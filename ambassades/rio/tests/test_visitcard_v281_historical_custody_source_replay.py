"""v28.1 genuine historical observer signatures, isolated v27.8 source.

The real v28.0 verifier and v27.8 subject builder are exercised. Only the
v27.8 current-source verification is mocked; its existing tests stay intact.
"""
import copy
import unittest
from unittest.mock import patch

import test_visitcard_v280_rotated_custody_continuity as prior
from visitcard_v278_rotated_publication_custody import subject, DOMAIN_A, DOMAIN_B
from visitcard_v74_trusted_time import _digest
from visitcard_v281_historical_custody_source_replay import (
    verify_in_transaction, inspect, execution_permitted, MAX_PREFIXES, PASS,
)


class HistoricalCustodySourceReplayTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.V280RotatedCustodyContinuityTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.receipts = []
        self.checkpoints = []
        self.history = []
        for seq in (1, 2):
            common = dict(registry_identity=self.f.identity, sequence=seq,
                          anchor_sha256="1"*64, history_sha256="2"*64,
                          end_sha256="3"*64, succession_history_sha256="4"*64,
                          transition_roster_sha256="5"*64,
                          checkpoint_roster_sha256="6"*64)
            cp = {"payload": common}
            self.checkpoints.append(cp)
            self.receipts.append({"payload": dict(common,
                checkpoint_sha256=_digest(cp), publication_roster_sha256="9"*64)})
            self.history.append(self.make_pair(seq))
        self.source = dict(self.f.source, publication_config={
            "receipts": self.receipts, "checkpoint_config": {"checkpoints": self.checkpoints}})
        self.mock = patch("visitcard_v280_rotated_custody_continuity.verify_source",
                          return_value=(True, "VERIFIED_DUAL_ROTATED_PUBLICATION_CUSTODY_INFORMATIONAL_HOLD"))
        self.upstream = self.mock.start()
        self.addCleanup(self.mock.stop)

    def make_pair(self, seq, **changes):
        common = dict(identity=self.f.identity, receipts=self.receipts[:seq],
                      checkpoints=self.checkpoints[:seq])
        a = subject(**common, observer="A", observer_keys=self.f.keys_a)
        b = subject(**common, observer="B", observer_keys=self.f.keys_b)
        a.update(changes)
        b.update(changes)
        return {"a": prior.sign(a, self.f.private_a, DOMAIN_A),
                "b": prior.sign(b, self.f.private_b, DOMAIN_B)}

    def params(self, history=None, source=None):
        h = self.history if history is None else history
        src = dict(self.source if source is None else source,
                   observer_a=h[-1]["a"], observer_b=h[-1]["b"],
                   expected_a_sha256=_digest(h[-1]["a"]),
                   expected_b_sha256=_digest(h[-1]["b"]))
        return self.f.params(history=h, source=src)

    def test_exact_prefix_replay(self):
        self.assertEqual(verify_in_transaction(**self.params()), (True, PASS))
        self.assertTrue(self.f.db.in_transaction)
        self.upstream.assert_called_once()

    def test_jointly_signed_false_historical_claim(self):
        h = [self.make_pair(1, publication_history_sha256="f"*64), self.history[1]]
        self.assertEqual(verify_in_transaction(**self.params(h)),
                         (False, "CUSTODY_HISTORICAL_SOURCE_DIVERGENCE"))

    def test_false_checkpoint_history(self):
        h = [self.make_pair(1, checkpoint_history_sha256="f"*64), self.history[1]]
        self.assertEqual(verify_in_transaction(**self.params(h)),
                         (False, "CUSTODY_HISTORICAL_SOURCE_DIVERGENCE"))

    def test_false_historical_end(self):
        h = [self.make_pair(1, publication_end_sha256="f"*64), self.history[1]]
        self.assertFalse(verify_in_transaction(**self.params(h))[0])

    def test_boolean_version_is_not_canonical_integer(self):
        h = [self.make_pair(1, version=True), self.history[1]]
        self.assertEqual(verify_in_transaction(**self.params(h)),
                         (False, "CUSTODY_HISTORICAL_SOURCE_DIVERGENCE"))

    def test_wrong_count(self):
        src = dict(self.source, publication_config={"receipts": self.receipts[:1],
                   "checkpoint_config": {"checkpoints": self.checkpoints}})
        self.assertEqual(verify_in_transaction(**self.params(source=src)),
                         (False, "CUSTODY_SOURCE_REPLAY_COUNT_OR_LIMIT"))
        self.upstream.assert_not_called()

    def test_prefix_capacity(self):
        args = self.params()
        args["history"] = self.history * (MAX_PREFIXES + 1)
        self.assertEqual(verify_in_transaction(**args),
                         (False, "CUSTODY_SOURCE_REPLAY_COUNT_OR_LIMIT"))
        self.upstream.assert_not_called()

    def test_byte_budget(self):
        src = copy.deepcopy(self.source)
        src["publication_config"]["receipts"][0]["extra"] = "x" * (2*1024*1024)
        self.assertEqual(verify_in_transaction(**self.params(source=src)),
                         (False, "CUSTODY_SOURCE_REPLAY_BYTE_LIMIT"))
        self.upstream.assert_not_called()

    def test_upstream_refusal_preserved(self):
        self.upstream.return_value = (False, "SOURCE_REFUSED")
        self.assertEqual(verify_in_transaction(**self.params()), (False, "SOURCE_REFUSED"))

    def test_invalid_signature_still_refused(self):
        h = copy.deepcopy(self.history)
        h[0]["a"]["signatures"]["a1"] = h[0]["a"]["signatures"]["a2"]
        self.assertFalse(verify_in_transaction(**self.params(h))[0])
        self.upstream.assert_not_called()

    def test_inspect_rolls_back_read_transaction(self):
        args = self.params()
        self.f.db.rollback()
        self.assertEqual(inspect(**args), (True, PASS))
        self.assertFalse(self.f.db.in_transaction)

    def test_no_execution_or_implicit_transaction(self):
        self.f.db.rollback()
        self.assertFalse(verify_in_transaction(**self.params())[0])
        self.assertFalse(execution_permitted())
