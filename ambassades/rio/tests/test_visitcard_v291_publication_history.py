"""v29.1 real synthetic checkpoint/publication signatures and history pins."""
import sqlite3
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import test_visitcard_v290_publication_recovery as prior
import visitcard_v290_publication_recovery as publication
import visitcard_v291_publication_history as candidate


class PublicationHistoryTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.PublicationRecoveryTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.first = self.f.params()
        self.assertEqual(publication.reconcile(**self.first), (True, publication.PASS))
        self.db = self.first["db"]

    def params(self):
        p = self.first
        pin = p["expected_receipt_sha256"]
        return dict(producer_id=p["producer_id"], registry_identity=p["registry_identity"],
            checkpoints=(p["previous_raw"], p["current_raw"]),
            expected_genesis_sha256=p["previous_pin"],
            expected_history_sha256=candidate.history_pin([pin]),
            expected_end_receipt_sha256=pin, expected_publication_count=1,
            minimum_publication_count=1, trusted_prefix_sha256=candidate.history_pin([pin]),
            minimum_journal_count=p["current_count"], checkpoint_keys=p["checkpoint_keys"],
            checkpoint_roster_pin=p["checkpoint_roster_pin"],
            publisher_keys=p["publisher_keys"], publisher_roster_pin=p["publisher_roster_pin"])

    def extend(self):
        key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        journal = self.f.f.f
        result = journal.update(journal.make_policy(3, "ACTIVE", key))
        # fixture head is still genesis; use the verified current journal head.
        if not result[0]:
            from visitcard_v288_producer_journal import _history
            self.db.execute("BEGIN")
            try:
                head = _history(self.db, **journal.scope)["head"]
            finally:
                self.db.rollback()
            result = journal.update(journal.make_policy(3, "ACTIVE", key), head=head)
        self.assertTrue(result[0], result)
        self.f.old = self.f.new
        self.f.new = self.f.f.params()
        second = self.f.params()
        self.assertEqual(publication.reconcile(**second), (True, publication.PASS))
        args = self.params()
        pins = [self.first["expected_receipt_sha256"], second["expected_receipt_sha256"]]
        args.update(checkpoints=args["checkpoints"] + (second["current_raw"],),
                    expected_history_sha256=candidate.history_pin(pins),
                    expected_end_receipt_sha256=pins[-1],
                    expected_publication_count=2, minimum_journal_count=second["current_count"])
        return args

    def check(self, args):
        return candidate.inspect(db=self.db, **args)

    def test_exact_history_and_transaction_cleanup(self):
        self.assertEqual(self.check(self.params()), (True, candidate.PASS))
        self.assertFalse(self.db.in_transaction)
        self.assertFalse(candidate.execution_permitted())

    def test_two_publications_preserve_trusted_prefix(self):
        args = self.extend()
        self.assertEqual(self.check(args), (True, candidate.PASS))
        self.assertFalse(self.check(dict(args, trusted_prefix_sha256="f"*64))[0])

    def test_older_history_rejected_after_extension(self):
        old = self.params()
        self.extend()
        self.assertEqual(self.check(old), (False, "PUBLICATION_HISTORY_COUNT_DIVERGENCE"))

    def test_reversed_checkpoints_refused(self):
        args = self.params()
        self.assertEqual(self.check(dict(args, checkpoints=args["checkpoints"][::-1])),
                         (False, "PUBLICATION_HISTORY_CHECKPOINT_ORDER"))

    def test_wrong_genesis_or_end_anchor(self):
        args = self.params()
        self.assertEqual(self.check(dict(args, expected_genesis_sha256="f"*64)),
                         (False, "PUBLICATION_HISTORY_GENESIS_DIVERGENCE"))
        self.assertEqual(self.check(dict(args, expected_end_receipt_sha256="f"*64)),
                         (False, "PUBLICATION_HISTORY_ANCHOR_DIVERGENCE"))

    def test_wrong_full_history_or_minimum(self):
        args = self.params()
        self.assertFalse(self.check(dict(args, expected_history_sha256="f"*64))[0])
        self.assertFalse(self.check(dict(args, minimum_publication_count=2))[0])
        self.assertFalse(self.check(dict(args, minimum_journal_count=3))[0])
        self.assertFalse(self.check(dict(args, expected_publication_count=True))[0])

    def test_noncanonical_checkpoint_refused(self):
        args = self.params()
        args["checkpoints"] = (args["checkpoints"][0] + b" ", args["checkpoints"][1])
        self.assertFalse(self.check(args)[0])

    def test_unconnected_receipt_refused(self):
        self.db.execute("INSERT INTO main."+publication.TABLE+" VALUES(?,?,?,?)",
                        ("1"*64, "2"*64, "3"*64, b"{}"))
        self.db.commit()
        self.assertEqual(self.check(self.params()), (False, "PUBLICATION_HISTORY_COUNT_DIVERGENCE"))

    def test_missing_receipt_after_privileged_deletion(self):
        self.db.execute("DROP TRIGGER main.rio_v290_no_delete")
        self.db.execute("DELETE FROM main."+publication.TABLE)
        self.db.commit()
        self.assertEqual(self.check(self.params()), (False, "PUBLICATION_HISTORY_COUNT_DIVERGENCE"))

    def test_witness_reuse_and_wrong_roster(self):
        args = self.params()
        self.assertFalse(self.check(dict(args, publisher_roster_pin="f"*64))[0])
        self.assertEqual(self.check(dict(args, publisher_keys=args["checkpoint_keys"],
                                        publisher_roster_pin=args["checkpoint_roster_pin"])),
                         (False, "PUBLICATION_HISTORY_WITNESS_REUSE"))

    def test_caller_transaction_and_no_writes(self):
        args = self.params()
        before = self.db.execute("SELECT * FROM main."+publication.TABLE).fetchall()
        self.db.execute("BEGIN")
        self.assertFalse(self.check(args)[0])
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(candidate.verify_in_transaction(db=self.db, **args), (True, candidate.PASS))
        self.db.rollback()
        self.assertEqual(self.db.execute("SELECT * FROM main."+publication.TABLE).fetchall(), before)
