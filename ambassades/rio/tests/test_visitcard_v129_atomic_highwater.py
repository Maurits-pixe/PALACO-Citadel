"""Real signatures and SQLite; only downstream historical replay is isolated."""
import base64
import sqlite3
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_visitcard_v125_consumption as fixture
import visitcard_v128_atomic_highwater as atomic
import visitcard_v126_consumption_highwater as hw
import visitcard_v118_quarantine_gate as custody
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class AtomicHighwaterTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ConsumptionTests("test_authentic_receipt_consumed_once")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.private={n:Ed25519PrivateKey.generate() for n in ("hw-a","hw-b")}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        self.anchor=self.checkpoint([],[])

    def checkpoint(self,history,previous):
        payload=hw.subject(self.f.identity,history,previous)
        envelope={"payload":payload,"signatures":{
            n:base64.urlsafe_b64encode(k.sign(hw.DOMAIN+n.encode()+b"\x00"+
                _canonical(payload))).rstrip(b"=").decode()
            for n,k in self.private.items()}}
        return dict(history=history,previous_history=previous,
            pinned_previous_sha256=_digest(previous),pinned_checkpoint_sha256=_digest(envelope),
            checkpoint=envelope,witness_keys=self.keys)

    def verify(self,calls=0,side_effect=None,**changes):
        args=dict(self.f.args,highwater=self.anchor)
        args.update(changes)
        with patch.object(custody,"verify_rotated_attested_replay",
                return_value=(True,"TEST_REPLAY"),side_effect=side_effect) as mock:
            result=atomic.verify_highwater_and_consume(**args)
            self.assertEqual(mock.call_count,calls)
        return result

    def advance(self):
        history=[dict(sequence=1,challenge=self.f.args["challenge"],
                      receipt_sha256=_digest(self.f.args["receipt"]))]
        self.f.args["challenge"]="f"*64
        self.f.sign()
        return history

    def test_consumption_pending_external_checkpoint(self):
        self.assertEqual(self.verify(1),
            (True,"GENERATION_RECEIPT_CONSUMED_PENDING_EXTERNAL_CHECKPOINT_HOLD"))
        self.advance()
        self.assertEqual(self.verify(),(False,"HIGHWATER_LOCAL_HISTORY_DIVERGENCE"))

    def test_fresh_checkpoint_allows_next_consumption(self):
        self.assertTrue(self.verify(1)[0])
        history=self.advance()
        self.anchor=self.checkpoint(history,[])
        self.assertTrue(self.verify(1)[0])
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM rio_v124_consumed").fetchone(),(2,))

    def test_reopened_registry_requires_fresh_checkpoint(self):
        self.assertTrue(self.verify(1)[0])
        self.advance()
        db=sqlite3.connect(self.f.f.r.path)
        try:
            self.assertEqual(self.verify(db=db),(False,"HIGHWATER_LOCAL_HISTORY_DIVERGENCE"))
        finally:
            db.close()

    def test_forged_checkpoint_denied(self):
        envelope=self.anchor["checkpoint"]
        envelope["signatures"]["hw-a"]=envelope["signatures"]["hw-b"]
        self.anchor["pinned_checkpoint_sha256"]=_digest(envelope)
        self.assertFalse(self.verify()[0])

    def test_same_transaction_mutation_detected(self):
        def replay(**kwargs):
            self.f.db.execute("INSERT INTO rio_v124_consumed VALUES (?,?)",("1"*64,"2"*64))
            return True,"TEST_REPLAY"
        self.assertEqual(self.verify(1,side_effect=replay),(False,"HIGHWATER_FENCE_DIVERGENCE"))
        self.assertEqual(self.f.db.execute("SELECT count(*) FROM rio_v124_consumed").fetchone(),(0,))

    def test_concurrent_writer_fenced(self):
        def replay(**kwargs):
            other=sqlite3.connect(self.f.f.r.path,timeout=0)
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    other.execute("BEGIN IMMEDIATE")
            finally:
                other.close()
            return True,"TEST_REPLAY"
        self.assertTrue(self.verify(1,side_effect=replay)[0])

    def test_lost_transaction_denied(self):
        def replay(**kwargs):
            self.f.db.rollback()
            return True,"TEST_REPLAY"
        self.assertEqual(self.verify(1,side_effect=replay),(False,"CONSUMPTION_FENCE_LOST"))

    def test_execution_denied(self):
        self.assertFalse(atomic.execution_permitted())
