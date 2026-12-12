"""RIO v7.2 independently signed audit-bundle notarization regressions."""
import base64
from datetime import datetime,timedelta,timezone
import hashlib
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from test_visitcard_v71_audit_bundle import V71IndependentBundleTests
from visitcard_v72_notary import (
    DOMAIN,SCOPE,GENESIS,NotaryState,initialize_notary_ledger,
    append_notary_receipts,inspect_notary_head,execution_permitted
)
from visitcard_witness_enrollment import _canonical

NOW=datetime(2026,11,29,4,0,tzinfo=timezone.utc)


class V72NotaryTests(unittest.TestCase):
    def setUp(self):
        self.f=V71IndependentBundleTests("test_self_contained_offline_signed_bundle_verifies")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.ids=("auditor-one","auditor-two")
        self.private=[Ed25519PrivateKey.generate() for _ in self.ids]
        self.roots={n:k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
                    for n,k in zip(self.ids,self.private)}
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=str(Path(self.tmp.name)/"notary.sqlite")
        self.db=sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        initialize_notary_ledger(self.db)
        self.seq=0
        self.head=GENESIS
        self.receipts=[self.sign(i) for i in range(2)]

    def sign(self,i,*,bundle=None,seq=1,previous=GENESIS,decision="AUDIT_ACCEPTED_INFORMATIONAL",
             observed=NOW,expires=None,audit_head=None,proof_head=None,
             auditor_id=None,key=None):
        f=self.f.f
        p={
            "version":1,"scope":SCOPE,
            "auditor_id":self.ids[i] if auditor_id is None else auditor_id,
            "bundle_sha256":self.f.digest if bundle is None else bundle,
            "audit_sequence":f.audit_seq,
            "audit_head_sha256":f.audit_head if audit_head is None else audit_head,
            "proof_sequence":f.proof_seq,
            "proof_head_sha256":f.proof_head if proof_head is None else proof_head,
            "notary_sequence":seq,"previous_notary_sha256":previous,
            "observed_at":observed.isoformat(),
            "expires_at":(NOW+timedelta(minutes=10) if expires is None else expires).isoformat(),
            "decision":decision,"go13":"HOLD",
        }
        signing=self.private[i] if key is None else key
        signature=signing.sign(DOMAIN+self.ids[i].encode()+b"\x00"+_canonical(p))
        return {"payload":p,"auditor_id":self.ids[i],
                "signature":base64.urlsafe_b64encode(signature).rstrip(b"=").decode()}

    def append(self,**kw):
        f=self.f.f
        return append_notary_receipts(
            kw.get("db",self.db),bundle=kw.get("bundle",self.f.raw),
            receipts=kw.get("receipts",self.receipts),
            pinned_archive_keys=kw.get("archive_keys",f.signed.keys),
            archive_ids=f.signed.ids,pinned_auditor_keys=kw.get("keys",self.roots),
            expected_auditor_ids=kw.get("ids",self.ids),
            audit_sequence=f.audit_seq,audit_head_sha256=f.audit_head,
            proof_sequence=f.proof_seq,proof_head_sha256=f.proof_head,
            independently_pinned_notary_sequence=kw.get("seq",self.seq),
            independently_pinned_notary_head_sha256=kw.get("head",self.head),
            independently_pinned_bundle_sha256=kw.get("pin",self.f.digest),
            now=kw.get("now",NOW),
        )

    def saved(self,**kw):
        r=self.append(**kw)
        self.assertEqual(r.state,NotaryState.ACKNOWLEDGED_QUARANTINED,r.blockers)
        self.seq=r.sequence
        self.head=r.head_sha256
        return r

    def inspect(self,**kw):
        return inspect_notary_head(
            kw.get("db",self.db),
            pinned_auditor_keys=kw.get("keys",self.roots),
            expected_auditor_ids=kw.get("ids",self.ids),
            independently_pinned_notary_sequence=kw.get("seq",self.seq),
            independently_pinned_notary_head_sha256=kw.get("head",self.head),
        )

    def test_two_signed_receipts_append_quarantined(self):
        r=self.saved()
        self.assertEqual(r.sequence,1)
        self.assertEqual(self.inspect().state,NotaryState.VERIFIED_INFORMATIONAL)
        self.assertFalse(r.activation_permitted)

    def test_restart_rechecks_original_signatures(self):
        self.saved()
        db=sqlite3.connect(self.path)
        try: self.assertEqual(self.inspect(db=db).state,NotaryState.VERIFIED_INFORMATIONAL)
        finally: db.close()

    def test_record_only_contains_public_signed_receipts(self):
        self.saved()
        row=self.db.execute("SELECT evidence_json FROM rio_v72_notary").fetchone()[0]
        self.assertNotIn("private_key",row)
        self.assertIn("auditor-one",row)
        self.assertIn("auditor-two",row)

    def test_duplicate_package_replay_cannot_insert(self):
        self.saved()
        self.assertEqual(self.append().state,NotaryState.BLOCKED)
        self.assertEqual(self.db.execute("SELECT count(*) FROM rio_v72_notary").fetchone()[0],1)

    def test_old_notary_head_cannot_verify(self):
        self.saved()
        self.assertEqual(self.inspect(seq=0,head=GENESIS).state,NotaryState.BLOCKED)

    def test_old_notary_head_cannot_write(self):
        self.saved()
        self.assertEqual(self.append(seq=0,head=GENESIS).state,NotaryState.BLOCKED)

    def test_wrong_bundle_pin_fails_before_local_write(self):
        self.assertEqual(self.append(pin="f"*64).state,NotaryState.BLOCKED)
        self.assertEqual(self.db.execute("SELECT count(*) FROM rio_v72_notary").fetchone()[0],0)

    def test_missing_archive_public_keys_blocks(self):
        self.assertEqual(self.append(archive_keys={}).state,NotaryState.BLOCKED)

    def test_missing_auditor_roots_blocks(self):
        self.assertEqual(self.append(keys={}).state,NotaryState.BLOCKED)

    def test_same_auditor_public_key_rejected(self):
        roots={n:self.roots[self.ids[0]] for n in self.ids}
        self.assertEqual(self.append(keys=roots).state,NotaryState.BLOCKED)

    def test_wrong_auditor_order_blocks(self):
        self.assertEqual(self.append(ids=(self.ids[1],self.ids[0])).state,NotaryState.BLOCKED)

    def test_one_receipt_cannot_notarize(self):
        self.assertEqual(self.append(receipts=self.receipts[:1]).state,NotaryState.BLOCKED)

    def test_forged_auditor_signature_blocks(self):
        notes=[self.receipts[0],{**self.receipts[1],"signature":"A"*86}]
        self.assertEqual(self.append(receipts=notes).state,NotaryState.BLOCKED)

    def test_cross_bundle_receipt_fails(self):
        notes=[self.receipts[0],self.sign(1,bundle="f"*64)]
        self.assertEqual(self.append(receipts=notes).state,NotaryState.BLOCKED)

    def test_wrong_previous_head_fails(self):
        notes=[self.receipts[0],self.sign(1,previous="f"*64)]
        self.assertEqual(self.append(receipts=notes).state,NotaryState.BLOCKED)

    def test_wrong_audit_head_in_receipt_fails(self):
        notes=[self.receipts[0],self.sign(1,audit_head="f"*64)]
        self.assertEqual(self.append(receipts=notes).state,NotaryState.BLOCKED)

    def test_wrong_proof_head_in_receipt_fails(self):
        notes=[self.receipts[0],self.sign(1,proof_head="f"*64)]
        self.assertEqual(self.append(receipts=notes).state,NotaryState.BLOCKED)

    def test_wrong_notary_sequence_fails(self):
        notes=[self.receipts[0],self.sign(1,seq=2)]
        self.assertEqual(self.append(receipts=notes).state,NotaryState.BLOCKED)

    def test_expired_receipt_is_rejected(self):
        notes=[self.receipts[0],self.sign(1,expires=NOW-timedelta(seconds=1))]
        self.assertEqual(self.append(receipts=notes).state,NotaryState.BLOCKED)

    def test_future_timestamp_rejected(self):
        notes=[self.receipts[0],self.sign(1,observed=NOW+timedelta(minutes=1))]
        self.assertEqual(self.append(receipts=notes).state,NotaryState.BLOCKED)

    def test_negative_auditor_decision_not_accepted(self):
        notes=[self.receipts[0],self.sign(1,decision="RELEASE")]
        self.assertEqual(self.append(receipts=notes).state,NotaryState.BLOCKED)

    def test_receipt_update_forbidden_by_trigger(self):
        self.saved()
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE rio_v72_notary SET evidence_json='{}'")
        self.db.rollback()

    def test_receipt_delete_forbidden_by_trigger(self):
        self.saved()
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("DELETE FROM rio_v72_notary")
        self.db.rollback()

    def test_bypassed_trigger_tampering_detected(self):
        self.saved()
        self.db.execute("DROP TRIGGER rio_v72_no_update")
        self.db.execute("UPDATE rio_v72_notary SET evidence_json='{}'")
        self.db.commit()
        self.assertEqual(self.inspect().state,NotaryState.BLOCKED)

    def test_removed_row_detected_against_pin(self):
        self.saved()
        self.db.execute("DROP TRIGGER rio_v72_no_delete")
        self.db.execute("DELETE FROM rio_v72_notary")
        self.db.commit()
        self.assertEqual(self.inspect().state,NotaryState.BLOCKED)

    def test_local_failure_never_grants_authority(self):
        from visitcard_v72_notary import NotaryReview
        for state in NotaryState:
            obj=NotaryReview(state,())
            self.assertFalse(obj.release_permitted)
            self.assertFalse(obj.merge_permitted)
            self.assertFalse(obj.activation_permitted)
            self.assertFalse(execution_permitted(obj))
