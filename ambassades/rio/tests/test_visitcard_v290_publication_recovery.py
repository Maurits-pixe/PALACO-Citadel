"""Real synthetic publisher signatures, checkpoint replay and local recovery."""
import sqlite3
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_visitcard_v289_producer_checkpoint as prior
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_witness_enrollment import _canonical
from visitcard_v288_producer_journal import _hash
import visitcard_v290_publication_recovery as candidate


class PublicationRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.ProducerCheckpointTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.old = self.f.params()
        result = self.f.f.update(self.f.f.make_policy(2, "REVOKED"))
        self.assertTrue(result[0], result)
        self.new = self.f.params()
        self.private = {name: Ed25519PrivateKey.generate() for name in ("p1", "p2")}

    def params(self, private=None, **changes):
        private = self.private if private is None else private
        keys = self.f.public(private)
        scope = self.f.f.scope
        data = dict(scope, previous_pin=self.old["expected_checkpoint_sha256"],
            previous_count=self.old["expected_count"],
            current_pin=self.new["expected_checkpoint_sha256"],
            current_count=self.new["expected_count"],
            checkpoint_roster_pin=self.new["expected_roster_sha256"], publisher_keys=keys)
        payload = candidate.subject(**data)
        payload.update(changes)
        raw = _canonical(sign(payload, private, candidate.DOMAIN))
        return dict(data, db=self.f.f.db, previous_raw=self.old["checkpoint_raw"],
            current_raw=self.new["checkpoint_raw"], minimum_count=self.new["expected_count"],
            checkpoint_keys=self.f.keys, publisher_roster_pin=roster(keys),
            receipt_raw=raw, expected_receipt_sha256=_hash(raw))

    def test_record_and_retry_after_restart(self):
        args = self.params()
        self.assertEqual(candidate.reconcile(**args), (True, candidate.PASS))
        self.f.f.db.close()
        self.f.f.db = sqlite3.connect(self.f.f.path)
        args["db"] = self.f.f.db
        self.assertEqual(candidate.reconcile(**args), (True, candidate.ALREADY))
        self.assertEqual(args["db"].execute("SELECT count(*) FROM main."+candidate.TABLE)
                         .fetchone(), (1,))
        self.assertFalse(candidate.execution_permitted())

    def test_wrong_receipt_pin(self):
        args = dict(self.params(), expected_receipt_sha256="f"*64)
        self.assertEqual(candidate.reconcile(**args),
                         (False, "PUBLICATION_RECEIPT_PIN_DIVERGENCE"))

    def test_signed_false_transition(self):
        for changes in (dict(previous_count=True), dict(current_count=9),
                        dict(previous_checkpoint_sha256="f"*64)):
            self.assertFalse(candidate.reconcile(**self.params(**changes))[0])

    def test_checkpoint_witness_reuse(self):
        private = dict(self.private, p1=self.f.private["w1"])
        self.assertEqual(candidate.reconcile(**self.params(private)),
                         (False, "PUBLICATION_WITNESS_REUSE"))

    def test_revoked_producer_key_reuse(self):
        private = dict(self.private, p1=self.f.f.key)
        self.assertEqual(candidate.reconcile(**self.params(private)),
                         (False, "PUBLICATION_WITNESS_REUSE"))

    def test_rollback_floor(self):
        args = self.params()
        args["minimum_count"] = args["current_count"] + 1
        self.assertEqual(candidate.reconcile(**args), (False, "PUBLICATION_ROLLBACK"))

    def test_wrong_predecessor_bytes(self):
        args = self.params()
        args["previous_raw"] += b" "
        self.assertEqual(candidate.reconcile(**args),
                         (False, "PUBLICATION_PREDECESSOR_DIVERGENCE"))

    def test_wrong_successor_bytes(self):
        args = self.params()
        args["current_raw"] += b" "
        self.assertEqual(candidate.reconcile(**args),
                         (False, "PUBLICATION_SUCCESSOR_DIVERGENCE"))

    def test_conflicting_valid_receipt_refused(self):
        args = self.params()
        self.assertTrue(candidate.reconcile(**args)[0])
        alternate = {name: Ed25519PrivateKey.generate() for name in ("q1", "q2")}
        self.assertEqual(candidate.reconcile(**self.params(alternate)),
                         (False, "PUBLICATION_RECEIPT_CONFLICT"))

    def test_caller_transaction_untouched(self):
        args = self.params()
        args["db"].execute("BEGIN")
        self.assertEqual(candidate.reconcile(**args), (False, "INVALID_PUBLICATION_RUNTIME"))
        self.assertTrue(args["db"].in_transaction)
        args["db"].rollback()

    def test_direct_update_delete_refused(self):
        args = self.params()
        self.assertTrue(candidate.reconcile(**args)[0])
        for sql in ("UPDATE main."+candidate.TABLE+" SET receipt_pin='x'",
                    "DELETE FROM main."+candidate.TABLE):
            with self.assertRaises(sqlite3.IntegrityError):
                args["db"].execute(sql)
            args["db"].rollback()
