"""Real Ed25519 quarantine checkpoints over persistent recovery history."""
import base64
import copy
import sqlite3
import unittest
from contextlib import closing
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_visitcard_v183_recovery_quarantine as fixture
import visitcard_v186_quarantine_checkpoint as checkpoint
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class QuarantineCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RecoveryQuarantineTests("test_authentic_recovery_remains_quarantined")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.identity=self.f.identity
        self.marker=self.f.f.config["marker_pin"]
        self.private={n:Ed25519PrivateKey.generate() for n in ("quarantine-a","quarantine-b")}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        self.previous=[]
        self.history=self.f.first()
        self.sign()

    def envelope(self,history):
        p=checkpoint.subject(self.identity,self.marker,history,self.keys)
        return dict(payload=p,signatures={n:base64.urlsafe_b64encode(
            k.sign(checkpoint.DOMAIN+n.encode()+b"\x00"+_canonical(p))).rstrip(b"=").decode()
            for n,k in self.private.items()})

    def sign(self):
        self.old=self.envelope(self.previous)
        self.current=self.envelope(self.history)

    def args(self):
        return dict(identity=self.identity,marker_pin=self.marker,history=self.history,
            previous_history=self.previous,checkpoint=self.current,
            expected_checkpoint_sha256=_digest(self.current),previous_checkpoint=self.old,
            expected_previous_sha256=_digest(self.old),witness_keys=self.keys)

    def verify(self,**changes):
        args=dict(self.args(),**changes)
        result=checkpoint.inspect(db=self.db,**args)
        self.assertFalse(self.db.in_transaction)
        return result

    def test_authentic_checkpoint(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_SIGNED_QUARANTINED_HOLD"))

    def test_authentic_extension(self):
        self.previous=self.history
        self.f.f.config["incident_pin"]="8"*64
        self.f.f.sign()
        self.assertTrue(self.f.record(_digest(self.previous))[0])
        self.history=self.f.history()
        self.sign()
        self.assertTrue(self.verify()[0])

    def test_same_history_reverification(self):
        self.previous=self.history
        self.sign()
        self.assertTrue(self.verify()[0])

    def test_wrong_current_pin(self):
        self.assertFalse(self.verify(expected_checkpoint_sha256="0"*64)[0])

    def test_wrong_previous_pin(self):
        self.assertFalse(self.verify(expected_previous_sha256="0"*64)[0])

    def test_wrong_marker(self):
        self.assertFalse(self.verify(marker_pin="0"*64)[0])

    def test_forged_current_signature_with_new_pin(self):
        env=copy.deepcopy(self.current)
        env["signatures"]["quarantine-a"]=env["signatures"]["quarantine-b"]
        self.assertFalse(self.verify(checkpoint=env,expected_checkpoint_sha256=_digest(env))[0])

    def test_forged_previous_signature_with_new_pin(self):
        env=copy.deepcopy(self.old)
        env["signatures"]["quarantine-a"]=env["signatures"]["quarantine-b"]
        self.assertFalse(self.verify(previous_checkpoint=env,expected_previous_sha256=_digest(env))[0])

    def test_duplicate_witness_keys(self):
        self.assertFalse(self.verify(witness_keys={n:self.keys["quarantine-a"] for n in self.keys})[0])

    def test_authentic_signed_rollback(self):
        self.previous=self.history
        self.history=[]
        self.sign()
        self.assertEqual(self.verify(),(False,"QUARANTINE_CHECKPOINT_PREFIX_DIVERGENCE"))

    def test_authentic_signed_fork(self):
        self.previous=self.history
        row=dict(self.history[0],incident_sha256="9"*64)
        row["entry_sha256"]=_digest({k:row[k] for k in checkpoint.FIELDS[:-1]})
        self.history=[row]
        self.sign()
        self.assertEqual(self.verify(),(False,"QUARANTINE_CHECKPOINT_PREFIX_DIVERGENCE"))

    def test_privileged_removal(self):
        self.db.execute("DROP TRIGGER main.rio_v182_no_delete")
        self.db.execute("DELETE FROM main.rio_v182_recovery_quarantine")
        self.db.commit()
        self.assertEqual(self.verify(),(False,"QUARANTINE_CHECKPOINT_LOCAL_DIVERGENCE"))

    def test_missing_register(self):
        self.db.execute("DROP TABLE main.rio_v182_recovery_quarantine")
        self.db.commit()
        self.assertFalse(self.verify()[0])

    def test_persistent_reopen(self):
        with closing(sqlite3.connect(self.f.f.c.f.path)) as reopened:
            self.assertEqual(checkpoint.inspect(db=reopened,**self.args()),
                (True,"VERIFIED_SIGNED_QUARANTINED_HOLD"))

    def test_caller_owned_transaction(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.assertTrue(checkpoint.verify_in_transaction(db=self.db,**self.args())[0])
            self.assertTrue(self.db.in_transaction)
            self.assertFalse(checkpoint.inspect(db=self.db,**self.args())[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_execution_denied(self):
        self.assertFalse(checkpoint.execution_permitted())
