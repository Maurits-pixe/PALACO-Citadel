import base64
import sqlite3
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_visitcard_v120_recovery_gate as fixture
import visitcard_v124_receipt_consumption as consumption
import visitcard_v122_generation_receipt as receipt
import visitcard_v118_quarantine_gate as custody
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class ConsumptionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RecoveryGateTests("test_empty_registry_and_signed_custody")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.r.db
        self.identity="a"*64
        consumption.initialize(self.db,registry_identity=self.identity)
        self.private={n:Ed25519PrivateKey.generate() for n in ("receipt-a","receipt-b")}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        self.args=dict(self.f.args)
        del self.args["incident_db"]
        self.args.update(db=self.db,registry_identity=self.identity,generation=0,
            challenge="e"*64,receipt_keys=self.keys)
        self.sign()

    def sign(self):
        p=receipt.subject(registry_identity=self.args["registry_identity"],
            ledger_sha256=self.args["pinned_ledger_sha256"],
            checkpoint_history_sha256=self.args["replay_parameters"]["pinned_history_sha256"],
            roster_history_sha256=self.args["replay_parameters"]["snapshot_succession"]["pinned_history_sha256"],
            generation=self.args["generation"],challenge=self.args["challenge"])
        self.args["expected_subject_sha256"]=_digest(p)
        self.args["receipt"]={"payload":p,"signatures":{
            n:base64.urlsafe_b64encode(k.sign(receipt.DOMAIN+n.encode()+b"\x00"+
                _canonical(p))).rstrip(b"=").decode() for n,k in self.private.items()}}

    def verify(self,calls=0,side_effect=None,**changes):
        args=dict(self.args)
        args.update(changes)
        with patch.object(custody,"verify_rotated_attested_replay",
                return_value=(True,"TEST_REPLAY"),side_effect=side_effect) as mock:
            result=consumption.verify_and_consume(**args)
            self.assertEqual(mock.call_count,calls)
        return result

    def test_authentic_receipt_consumed_once(self):
        self.assertEqual(self.verify(1),(True,"GENERATION_RECEIPT_CONSUMED_INFORMATIONAL_HOLD"))
        self.assertEqual(self.verify(),(False,"CHALLENGE_ALREADY_CONSUMED"))
        self.assertFalse(self.db.in_transaction)

    def test_reopen_preserves_consumption(self):
        self.assertTrue(self.verify(1)[0])
        other=sqlite3.connect(self.f.r.path)
        try:
            self.assertEqual(self.verify(db=other),(False,"CHALLENGE_ALREADY_CONSUMED"))
        finally:
            other.close()

    def test_denial_does_not_consume(self):
        self.assertEqual(self.verify(1,side_effect=lambda **kw:(False,"TEST_DENIAL")),
            (False,"TEST_DENIAL"))
        self.assertEqual(self.db.execute("SELECT count(*) FROM rio_v124_consumed").fetchone(),(0,))
        self.assertTrue(self.verify(1)[0])

    def test_forged_receipt_does_not_consume(self):
        self.args["receipt"]["signatures"]["receipt-a"]=self.args["receipt"]["signatures"]["receipt-b"]
        self.assertFalse(self.verify()[0])
        self.assertEqual(self.db.execute("SELECT count(*) FROM rio_v124_consumed").fetchone(),(0,))

    def test_wrong_registry_identity_denied(self):
        self.assertEqual(self.verify(registry_identity="b"*64),(False,"REGISTRY_IDENTITY_MISMATCH"))

    def test_concurrent_writer_fenced(self):
        def replay(**kw):
            other=sqlite3.connect(self.f.r.path,timeout=0)
            try:
                args=dict(self.args,db=other)
                self.assertEqual(consumption.verify_and_consume(**args),
                    (False,"INVALID_RECEIPT_CONSUMPTION"))
            finally:
                other.close()
            return True,"TEST_REPLAY"
        self.assertTrue(self.verify(1,side_effect=replay)[0])
        self.assertEqual(self.verify(),(False,"CHALLENGE_ALREADY_CONSUMED"))

    def test_uncommitted_consumption_rolled_back(self):
        other=sqlite3.connect(self.f.r.path)
        other.execute("BEGIN IMMEDIATE")
        other.execute("INSERT INTO rio_v124_consumed VALUES (?,?)",
            (self.args["challenge"],_digest(self.args["receipt"])))
        other.close()
        self.assertTrue(self.verify(1)[0])

    def test_incident_quarantine_precedes_consumption(self):
        self.assertTrue(self.f.r.append()[0])
        self.assertFalse(self.verify(pinned_ledger_sha256=self.f.r.full)[0])

    def test_execution_denied(self):
        self.assertFalse(consumption.execution_permitted())
