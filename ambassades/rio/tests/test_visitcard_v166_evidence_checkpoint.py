import base64
import copy
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import visitcard_v165_evidence_checkpoint as checkpoint
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
import test_visitcard_v152_source_admission as fixture

class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SourceAdmissionTests("test_authentic_source_admission")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.assertTrue(self.f.verify()[0])
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"journal.sqlite"
        self.db=sqlite3.connect(self.path)
        self.addCleanup(lambda:self.db.close())
        self.f.r.f.db.backup(self.db)
        self.history=[dict(zip(checkpoint.FIELDS,row)) for row in
            self.db.execute("SELECT sequence,identity,challenge,receipt_sha256,request_sha256,global_sha256 FROM main.rio_v163_evidence ORDER BY sequence")]
        self.assertEqual(len(self.history),1)
        self.identity=self.history[0]["identity"]
        self.private={name:Ed25519PrivateKey.generate() for name in ("checkpoint-a","checkpoint-b")}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        self.args=dict(identity=self.identity,start=2,history=self.history,
            previous_history=[],pinned_previous_checkpoint_sha256="a"*64,witness_keys=self.keys)
        self.sign()

    def sign(self):
        p=checkpoint.subject(self.identity,self.args["start"],self.args["history"],
            self.args["previous_history"],self.args["pinned_previous_checkpoint_sha256"])
        env=dict(payload=p,signatures={n:base64.urlsafe_b64encode(
            k.sign(checkpoint.DOMAIN+n.encode()+b"\x00"+_canonical(p))).rstrip(b"=").decode()
            for n,k in self.private.items()})
        self.args.update(checkpoint=env,pinned_checkpoint_sha256=_digest(env))

    def verify(self,**changes):
        args=dict(self.args,**changes)
        result=checkpoint.verify_checkpoint(db=self.db,**args)
        self.assertFalse(self.db.in_transaction)
        return result

    def test_authentic_checkpoint(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_EVIDENCE_CHECKPOINT_INFORMATIONAL_HOLD"))

    def test_persistent_reopen(self):
        self.db.close()
        self.db=sqlite3.connect(self.path)
        self.assertTrue(self.verify()[0])

    def test_wrong_external_pin(self):
        self.assertFalse(self.verify(pinned_checkpoint_sha256="0"*64)[0])

    def test_wrong_predecessor_pin(self):
        self.assertFalse(self.verify(pinned_previous_checkpoint_sha256="0"*64)[0])

    def test_forged_signature_even_with_new_pin(self):
        env=copy.deepcopy(self.args["checkpoint"])
        env["signatures"]["checkpoint-a"]=base64.urlsafe_b64encode(b"x"*64).rstrip(b"=").decode()
        self.assertFalse(self.verify(checkpoint=env,pinned_checkpoint_sha256=_digest(env))[0])

    def test_duplicate_witness_keys(self):
        keys={n:self.keys["checkpoint-a"] for n in self.keys}
        self.assertFalse(self.verify(witness_keys=keys)[0])

    def test_missing_register(self):
        self.db.execute("DROP TABLE main.rio_v163_evidence")
        self.db.commit()
        self.assertEqual(self.verify(),(False,"EVIDENCE_CHECKPOINT_REGISTER_MISSING"))

    def test_removed_historical_row(self):
        self.db.execute("DROP TRIGGER main.rio_v163_no_delete")
        self.db.execute("DELETE FROM main.rio_v163_evidence")
        self.db.commit()
        self.assertEqual(self.verify(),(False,"EVIDENCE_CHECKPOINT_HISTORY_DIVERGENCE"))

    def test_changed_global_hash(self):
        self.db.execute("DROP TRIGGER main.rio_v163_no_update")
        self.db.execute("UPDATE main.rio_v163_evidence SET global_sha256=?",("0"*64,))
        self.db.commit()
        self.assertEqual(self.verify(),(False,"EVIDENCE_CHECKPOINT_HISTORY_DIVERGENCE"))

    def test_older_database_rejected(self):
        self.db.execute("DROP TABLE main.rio_v163_evidence")
        self.db.execute("DROP TRIGGER main.rio_v130_no_delete")
        self.db.execute("DELETE FROM main.rio_v130_publications WHERE sequence=2")
        self.db.execute("DELETE FROM main.rio_v124_consumed WHERE challenge=?",(self.history[0]["challenge"],))
        self.db.commit()
        self.assertFalse(self.verify()[0])

    def test_invalid_prefix(self):
        previous=copy.deepcopy(self.history)
        previous[0]["global_sha256"]="0"*64
        self.assertFalse(self.verify(previous_history=previous)[0])

    def test_read_budget(self):
        with patch.object(checkpoint,"MAX_READ_BYTES",1):
            self.assertEqual(self.verify(),(False,"EVIDENCE_CHECKPOINT_READ_BUDGET"))

    def test_uncommitted_removal_rolled_back_on_close(self):
        self.db.execute("BEGIN IMMEDIATE")
        self.db.execute("DROP TABLE main.rio_v163_evidence")
        self.db.close()
        self.db=sqlite3.connect(self.path)
        self.assertTrue(self.verify()[0])

    def test_execution_denied(self):
        self.assertFalse(checkpoint.execution_permitted())
