"""Real acknowledgement signatures and SQLite; historical replay remains isolated."""
import base64
import sqlite3
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_visitcard_v131_publication as fixture
import visitcard_v132_publication_ack as ack
import visitcard_v130_publication_outbox as outbox
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class PublicationAckTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.PublicationTests("test_atomic_commit_and_recovery")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        ack.initialize(self.db)
        self.assertTrue(self.f.verify()[0])
        self.highwater=self.f.f.checkpoint(self.f.history,[])
        self.private={n:Ed25519PrivateKey.generate() for n in ("ack-a","ack-b")}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        self.sign()

    def sign(self):
        payload=ack.subject(outbox.request(**self.f.recovery),
                            self.highwater["pinned_checkpoint_sha256"])
        self.envelope={"payload":payload,"signatures":{
            n:base64.urlsafe_b64encode(k.sign(ack.DOMAIN+n.encode()+b"\x00"+
                _canonical(payload))).rstrip(b"=").decode()
            for n,k in self.private.items()}}
        self.pin=_digest(self.envelope)

    def verify(self,**changes):
        args=dict(self.f.recovery,db=self.db,highwater=self.highwater,
                  ack=self.envelope,ack_keys=self.keys,pinned_ack_sha256=self.pin)
        args.update(changes)
        return ack.acknowledge(**args)

    def count(self):
        return self.db.execute("SELECT count(*) FROM rio_v132_ack").fetchone()[0]

    def test_authentic_ack_and_idempotence(self):
        self.assertEqual(self.verify(),(True,"PUBLICATION_ACK_RECORDED_INFORMATIONAL_HOLD"))
        self.assertEqual(self.verify(),(True,"PUBLICATION_ACK_ALREADY_RECORDED_HOLD"))
        self.assertEqual(self.count(),1)

    def test_durable_reopen(self):
        self.assertTrue(self.verify()[0])
        other=sqlite3.connect(self.f.f.f.f.r.path)
        try:
            self.assertEqual(self.verify(db=other),(True,"PUBLICATION_ACK_ALREADY_RECORDED_HOLD"))
        finally:
            other.close()

    def test_forged_signature_with_recomputed_pin(self):
        self.envelope["signatures"]["ack-a"]=self.envelope["signatures"]["ack-b"]
        self.assertFalse(self.verify(pinned_ack_sha256=_digest(self.envelope))[0])
        self.assertEqual(self.count(),0)

    def test_wrong_ack_pin(self):
        self.assertFalse(self.verify(pinned_ack_sha256="0"*64)[0])

    def test_wrong_predecessor(self):
        self.assertFalse(self.verify(prior_checkpoint_sha256="0"*64)[0])

    def test_duplicate_witness_keys(self):
        self.keys["ack-b"]=self.keys["ack-a"]
        self.assertFalse(self.verify()[0])

    def test_highwater_witness_reuse(self):
        self.private=self.f.f.private
        self.keys=self.f.f.keys
        self.sign()
        self.assertEqual(self.verify(),(False,"ACK_WITNESS_REUSE"))

    def test_valid_conflicting_ack_not_overwritten(self):
        self.assertTrue(self.verify()[0])
        old=self.db.execute("SELECT ack_sha256 FROM rio_v132_ack").fetchone()
        self.private={n:Ed25519PrivateKey.generate() for n in self.private}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        self.sign()
        self.assertEqual(self.verify(),(False,"CONFLICTING_PUBLICATION_ACK"))
        self.assertEqual(self.db.execute("SELECT ack_sha256 FROM rio_v132_ack").fetchone(),old)

    def test_local_consumption_divergence(self):
        self.db.execute("DELETE FROM rio_v124_consumed")
        self.db.commit()
        self.assertEqual(self.verify(),(False,"ACK_HIGHWATER_LOCAL_HISTORY_DIVERGENCE"))
        self.assertEqual(self.count(),0)

    def test_storage_failure_is_atomic(self):
        self.db.execute("""CREATE TRIGGER reject_ack BEFORE INSERT ON rio_v132_ack
            BEGIN SELECT RAISE(ABORT,'test failure'); END""")
        self.db.commit()
        self.assertFalse(self.verify()[0])
        self.assertEqual(self.count(),0)
        self.assertFalse(self.db.in_transaction)
        self.assertEqual(self.f.counts(),(1,1))

    def test_ack_update_and_delete_denied(self):
        self.assertTrue(self.verify()[0])
        for sql in ("UPDATE rio_v132_ack SET ack_json='{}'","DELETE FROM rio_v132_ack"):
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(sql)
            self.db.rollback()
        self.assertEqual(self.count(),1)

    def test_execution_denied(self):
        self.assertFalse(ack.execution_permitted())
