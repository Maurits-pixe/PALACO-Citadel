"""Independent synthetic Ed25519 witnesses and file-backed journal replay."""
import sqlite3
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import test_visitcard_v288_producer_journal as prior
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v288_producer_journal import _history, TABLE
from visitcard_v173_state_transition import roster
from visitcard_witness_enrollment import _canonical
import visitcard_v289_producer_checkpoint as candidate


class ProducerCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.ProducerJournalTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.private = {name: Ed25519PrivateKey.generate() for name in ("w1", "w2")}
        self.keys = self.public(self.private)

    def public(self, private):
        return {name: key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                for name, key in private.items()}

    def params(self, private=None, **changes):
        private = self.private if private is None else private
        keys = self.public(private)
        db = self.f.db
        db.execute("BEGIN")
        try:
            state = _history(db, **self.f.scope)
        finally:
            db.rollback()
        p = candidate.subject(**self.f.scope, state=state, witness_keys=keys)
        p.update(changes)
        raw = _canonical(sign(p, private, candidate.DOMAIN))
        return dict(self.f.scope, checkpoint_raw=raw,
                    expected_checkpoint_sha256=prior.pin(raw),
                    expected_count=state["count"], minimum_count=state["count"],
                    witness_keys=keys, expected_roster_sha256=roster(keys))

    def check(self, args, db=None):
        return candidate.inspect(db=self.f.db if db is None else db, **args)

    def test_exact_checkpoint(self):
        args = self.params()
        self.assertEqual(self.check(args), (True, candidate.PASS))
        self.assertFalse(self.f.db.in_transaction)
        self.assertFalse(candidate.execution_permitted())

    def test_consumed_package_bound_to_checkpoint(self):
        result = self.f.consume(self.f.package())
        self.assertTrue(result[0], result)
        self.assertEqual(self.check(self.params()), (True, candidate.PASS))

    def test_local_suffix_requires_publication(self):
        args = self.params()
        result = self.f.consume(self.f.package())
        self.assertTrue(result[0], result)
        self.assertEqual(self.check(args), (False, candidate.RECOVERY))
        self.assertEqual(self.check(self.params()), (True, candidate.PASS))

    def test_old_database_rejected_against_new_checkpoint(self):
        old = sqlite3.connect(":memory:")
        self.addCleanup(old.close)
        self.f.db.backup(old)
        result = self.f.update(self.f.make_policy(2, "REVOKED"))
        self.assertTrue(result[0], result)
        self.assertEqual(self.check(self.params(), old),
                         (False, "PRODUCER_JOURNAL_ROLLBACK"))

    def test_old_checkpoint_below_external_minimum(self):
        args = self.params()
        args["minimum_count"] = 2
        self.assertEqual(self.check(args), (False, "PRODUCER_CHECKPOINT_ROLLBACK"))

    def test_signed_false_prefix_fields(self):
        for changes in (dict(journal_head_sha256="f"*64),
                        dict(revoked_keys_sha256="f"*64),
                        dict(consumed_packages_sha256="f"*64),
                        dict(policy_sha256="f"*64),
                        dict(count=True)):
            with self.subTest(changes=changes):
                self.assertFalse(self.check(self.params(**changes))[0])

    def test_wrong_roster_or_checkpoint_pin(self):
        args = self.params()
        self.assertEqual(self.check(dict(args, expected_roster_sha256="f"*64)),
                         (False, "PRODUCER_CHECKPOINT_ROSTER_DIVERGENCE"))
        self.assertEqual(self.check(dict(args, expected_checkpoint_sha256="f"*64)),
                         (False, "PRODUCER_CHECKPOINT_PIN_DIVERGENCE"))

    def test_producer_key_cannot_witness_even_after_revocation(self):
        private = dict(self.private, w1=self.f.key)
        self.assertEqual(self.check(self.params(private)),
                         (False, "PRODUCER_CHECKPOINT_WITNESS_REUSE"))
        result = self.f.update(self.f.make_policy(2, "REVOKED"))
        self.assertTrue(result[0], result)
        self.assertEqual(self.check(self.params(private)),
                         (False, "PRODUCER_CHECKPOINT_WITNESS_REUSE"))

    def test_duplicate_witness_keys_refused(self):
        args = self.params()
        args["witness_keys"] = {"w1": self.keys["w1"], "w2": self.keys["w1"]}
        self.assertFalse(self.check(args)[0])

    def test_noncanonical_checkpoint_refused_even_when_repinned(self):
        args = self.params()
        args["checkpoint_raw"] += b" "
        args["expected_checkpoint_sha256"] = prior.pin(args["checkpoint_raw"])
        self.assertFalse(self.check(args)[0])

    def test_transaction_boundary_and_no_mutation(self):
        args = self.params()
        db = self.f.db
        before = db.execute("SELECT * FROM main."+TABLE).fetchall()
        db.execute("BEGIN")
        self.assertFalse(self.check(args)[0])
        self.assertTrue(db.in_transaction)
        self.assertEqual(candidate.verify_in_transaction(db=db, **args), (True, candidate.PASS))
        db.rollback()
        self.assertEqual(db.execute("SELECT * FROM main."+TABLE).fetchall(), before)
