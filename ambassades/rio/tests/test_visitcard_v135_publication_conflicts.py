import base64
import copy
import os
import sqlite3
import tempfile
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import visitcard_v134_publication_conflicts as ledger
import visitcard_v124_receipt_consumption as consumption
from visitcard_v132_publication_ack import DOMAIN,SCOPE
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class PublicationConflictTests(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path=os.path.join(directory.name,"registry.sqlite")
        self.db=sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.identity="a"*64
        consumption.initialize(self.db,registry_identity=self.identity)
        ledger.initialize(self.db)
        self.private={n:Ed25519PrivateKey.generate() for n in ("ack-a","ack-b")}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        self.left=self.claim()
        self.right=self.claim(checkpoint_sha256="e"*64)
        self.evidence=ledger.conflict(self.left,self.right,self.keys,self.identity)
        self.empty=_digest([])
        self.full=_digest([self.evidence])

    def claim(self,**changes):
        p=dict(version=1,scope=SCOPE,registry_identity=self.identity,sequence=1,
               request_sha256="b"*64,prior_checkpoint_sha256="c"*64,
               checkpoint_sha256="d"*64,go13="HOLD")
        p.update(changes)
        return {"payload":p,"signatures":{
            n:base64.urlsafe_b64encode(k.sign(DOMAIN+n.encode()+b"\x00"+
                _canonical(p))).rstrip(b"=").decode() for n,k in self.private.items()}}

    def append(self,**changes):
        args=dict(db=self.db,identity=self.identity,keys=self.keys,
            left=self.left,right=self.right,pinned_previous_sha256=self.empty,
            pinned_next_sha256=self.full)
        args.update(changes)
        return ledger.record_conflict(**args)

    def inspect(self,pin,**changes):
        args=dict(db=self.db,identity=self.identity,keys=self.keys,pinned_history_sha256=pin)
        args.update(changes)
        return ledger.inspect(**args)

    def count(self):
        return self.db.execute("SELECT count(*) FROM rio_v134_conflicts").fetchone()[0]

    def test_empty_ledger(self):
        self.assertEqual(self.inspect(self.empty),(True,"VERIFIED_EMPTY_PUBLICATION_CONFLICT_LEDGER_HOLD"))

    def test_authentic_conflict_quarantined(self):
        self.assertEqual(self.append(),(True,"CONFLICT_RECORDED_QUARANTINE_HOLD"))
        self.assertEqual(self.inspect(self.full),(False,"AUTHENTIC_PUBLICATION_CONFLICT_QUARANTINED"))

    def test_reversed_claims_are_idempotent(self):
        self.assertTrue(self.append()[0])
        self.assertEqual(self.append(left=self.right,right=self.left,
            pinned_previous_sha256=self.full),(True,"CONFLICT_ALREADY_RECORDED_QUARANTINE_HOLD"))
        self.assertEqual(self.count(),1)

    def test_identical_claim_not_conflict(self):
        self.assertFalse(self.append(right=self.claim())[0])
        self.assertEqual(self.count(),0)

    def test_different_sequence_not_conflict(self):
        self.assertFalse(self.append(right=self.claim(sequence=2))[0])

    def test_forged_signature_not_recorded(self):
        forged=copy.deepcopy(self.right)
        forged["signatures"]["ack-a"]=forged["signatures"]["ack-b"]
        self.assertFalse(self.append(right=forged)[0])
        self.assertEqual(self.count(),0)

    def test_wrong_identity_not_recorded(self):
        self.assertFalse(self.append(right=self.claim(registry_identity="f"*64))[0])

    def test_boolean_version_rejected(self):
        self.assertFalse(self.append(right=self.claim(version=True))[0])

    def test_duplicate_witness_keys_rejected(self):
        self.assertFalse(self.append(keys={"ack-a":self.keys["ack-a"],
            "ack-b":self.keys["ack-a"]})[0])

    def test_wrong_next_pin_rolls_back(self):
        self.assertFalse(self.append(pinned_next_sha256="f"*64)[0])
        self.assertEqual(self.count(),0)
        self.assertFalse(self.db.in_transaction)

    def test_stale_previous_pin_denied(self):
        self.assertTrue(self.append()[0])
        self.assertEqual(self.append(),(False,"CONFLICT_PREVIOUS_PIN_MISMATCH"))

    def test_durable_reopen(self):
        self.assertTrue(self.append()[0])
        other=sqlite3.connect(self.path)
        try:
            self.assertEqual(self.inspect(self.full,db=other),
                (False,"AUTHENTIC_PUBLICATION_CONFLICT_QUARANTINED"))
        finally:
            other.close()

    def test_rollback_to_empty_database_detected(self):
        self.assertTrue(self.append()[0])
        other=sqlite3.connect(":memory:")
        try:
            consumption.initialize(other,registry_identity=self.identity)
            ledger.initialize(other)
            self.assertEqual(self.inspect(self.full,db=other),
                (False,"CONFLICT_HISTORY_PIN_MISMATCH"))
        finally:
            other.close()

    def test_privileged_deletion_detected(self):
        self.assertTrue(self.append()[0])
        self.db.execute("DROP TRIGGER rio_v134_no_delete")
        self.db.execute("DELETE FROM rio_v134_conflicts")
        self.db.commit()
        self.assertEqual(self.inspect(self.full),(False,"CONFLICT_HISTORY_PIN_MISMATCH"))

    def test_normal_update_delete_denied(self):
        self.assertTrue(self.append()[0])
        for sql in ("UPDATE rio_v134_conflicts SET record_json='{}'",
                    "DELETE FROM rio_v134_conflicts"):
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(sql)
            self.db.rollback()
        self.assertEqual(self.count(),1)

    def test_execution_denied(self):
        self.assertFalse(ledger.execution_permitted())
