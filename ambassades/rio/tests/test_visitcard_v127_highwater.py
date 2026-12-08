import base64
import sqlite3
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import visitcard_v126_consumption_highwater as hw
import visitcard_v124_receipt_consumption as consumption
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class HighwaterTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.identity="a"*64
        consumption.initialize(self.db,registry_identity=self.identity)
        self.history=[{"sequence":1,"challenge":"b"*64,"receipt_sha256":"c"*64},
                      {"sequence":2,"challenge":"d"*64,"receipt_sha256":"e"*64}]
        self.previous=self.history[:1]
        for r in self.history:
            self.db.execute("INSERT INTO rio_v124_consumed VALUES (?,?)",
                            (r["challenge"],r["receipt_sha256"]))
        self.db.commit()
        self.private={n:Ed25519PrivateKey.generate() for n in ("hw-a","hw-b")}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        self.sign()

    def sign(self):
        payload=hw.subject(self.identity,self.history,self.previous)
        self.checkpoint={"payload":payload,"signatures":{
            n:base64.urlsafe_b64encode(k.sign(hw.DOMAIN+n.encode()+b"\x00"+
                _canonical(payload))).rstrip(b"=").decode()
            for n,k in self.private.items()}}
        self.pin=_digest(self.checkpoint)

    def verify(self,**changes):
        args=dict(db=self.db,identity=self.identity,history=self.history,
            previous_history=self.previous,pinned_previous_sha256=_digest(self.previous),
            pinned_checkpoint_sha256=self.pin,checkpoint=self.checkpoint,witness_keys=self.keys)
        args.update(changes)
        return hw.verify_highwater(**args)

    def test_authentic_checkpoint(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_CONSUMPTION_HIGHWATER_INFORMATIONAL_HOLD"))
        self.assertFalse(self.db.in_transaction)

    def test_deleted_consumption_detected(self):
        self.db.execute("DELETE FROM rio_v124_consumed WHERE challenge=?",("d"*64,))
        self.db.commit()
        self.assertEqual(self.verify(),(False,"HIGHWATER_LOCAL_HISTORY_DIVERGENCE"))

    def test_replaced_receipt_detected(self):
        self.db.execute("UPDATE rio_v124_consumed SET receipt_sha256=? WHERE challenge=?",
                        ("f"*64,"d"*64))
        self.db.commit()
        self.assertFalse(self.verify()[0])

    def test_restored_empty_database_detected(self):
        other=sqlite3.connect(":memory:")
        try:
            consumption.initialize(other,registry_identity=self.identity)
            self.assertEqual(self.verify(db=other),(False,"HIGHWATER_LOCAL_HISTORY_DIVERGENCE"))
        finally:
            other.close()

    def test_extra_unpublished_consumption_detected(self):
        self.db.execute("INSERT INTO rio_v124_consumed VALUES (?,?)",("1"*64,"2"*64))
        self.db.commit()
        self.assertFalse(self.verify()[0])

    def test_forged_signature_even_with_recomputed_pin(self):
        self.checkpoint["signatures"]["hw-a"]=self.checkpoint["signatures"]["hw-b"]
        self.assertFalse(self.verify(pinned_checkpoint_sha256=_digest(self.checkpoint))[0])

    def test_external_checkpoint_pin_mismatch(self):
        self.assertFalse(self.verify(pinned_checkpoint_sha256="f"*64)[0])

    def test_previous_history_pin_mismatch(self):
        self.assertFalse(self.verify(pinned_previous_sha256="f"*64)[0])

    def test_rollback_of_signed_history_rejected(self):
        self.assertFalse(self.verify(history=[])[0])

    def test_duplicate_challenge_rejected(self):
        history=self.history+[dict(self.history[0],sequence=3)]
        self.assertFalse(self.verify(history=history)[0])

    def test_existing_transaction_preserved(self):
        self.db.execute("BEGIN")
        try:
            self.assertEqual(self.verify(),(False,"HIGHWATER_RUNTIME_INVALID"))
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_execution_denied(self):
        self.assertFalse(hw.execution_permitted())
