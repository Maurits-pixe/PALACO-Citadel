"""RIO v7.3 signed auditor rotations and historical notary succession tests."""
import base64
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from test_visitcard_v72_notary import V72NotaryTests,NOW
from visitcard_v72_notary import DOMAIN as NOTARY_DOMAIN
from visitcard_v73_auditor_succession import (
    DOMAIN,SCOPE,GENESIS,SuccessionState,initialize_succession_ledger,
    append_auditor_succession,inspect_succession_and_notary,execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class V73AuditorSuccessionTests(unittest.TestCase):
    def setUp(self):
        self.f=V72NotaryTests("test_two_signed_receipts_append_quarantined")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        initialize_succession_ledger(self.f.db)
        self.gids=("governance-custodian-a","governance-custodian-b")
        self.gov=[Ed25519PrivateKey.generate() for _ in range(2)]
        self.gkeys={x:k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
                    for x,k in zip(self.gids,self.gov)}
        self.newids=("auditor-three","auditor-four")
        self.newpriv=[Ed25519PrivateKey.generate() for _ in range(2)]
        self.newkeys={x:k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
                      for x,k in zip(self.newids,self.newpriv)}
        self.seq=0
        self.head=GENESIS
        self.effective=NOW+timedelta(minutes=5)
        self.event=self.make_event()

    def make_event(self,*,seq=1,previous=GENESIS,old=None,new=None,
                   keys=None,effective=None,signers=None,signing=None):
        ids=self.newids if new is None else new
        public=self.newkeys if keys is None else keys
        payload={"version":1,"scope":SCOPE,"sequence":seq,
            "previous_sha256":previous,
            "effective_at":(self.effective if effective is None else effective).isoformat(),
            "old_auditors":list(self.f.ids if old is None else old),
            "new_auditors":list(ids),
            "new_public_keys":{x:encoded(public[x]) for x in ids},
            "go13":"HOLD"}
        actors=self.gids if signers is None else signers
        keysigner=self.gov if signing is None else signing
        signatures={
            actor:encoded(key.sign(DOMAIN+actor.encode()+b"\x00"+_canonical(payload)))
            for actor,key in zip(actors,keysigner)
        }
        return {"payload":payload,"signatures":signatures}

    def change(self,**kw):
        return append_auditor_succession(self.f.db,
            event=kw.get("event",self.event),
            initial_keys=self.f.roots,initial_ids=self.f.ids,
            governor_keys=kw.get("governors",self.gkeys),
            governor_ids=self.gids,
            independently_pinned_sequence=kw.get("seq",self.seq),
            independently_pinned_head_sha256=kw.get("head",self.head))

    def saved(self,**kw):
        result=self.change(**kw)
        self.assertEqual(result.state,SuccessionState.HISTORICAL_QUARANTINE,result.blockers)
        self.seq=result.sequence
        self.head=result.head_sha256
        return result

    def inspect(self,**kw):
        return inspect_succession_and_notary(
            kw.get("db",self.f.db),
            initial_keys=self.f.roots,initial_ids=self.f.ids,
            governor_keys=kw.get("governors",self.gkeys),
            governor_ids=self.gids,
            independently_pinned_sequence=kw.get("seq",self.seq),
            independently_pinned_head_sha256=kw.get("head",self.head),
            independently_pinned_notary_sequence=kw.get("notary_seq",self.f.seq),
            independently_pinned_notary_head_sha256=kw.get("notary_head",self.f.head))

    def test_genesis_roster_and_empty_notary_history_valid(self):
        self.assertEqual(self.inspect().state,SuccessionState.VERIFIED_INFORMATIONAL)

    def test_original_notary_signatures_stay_valid_after_rotation(self):
        self.f.saved()
        self.saved()
        self.assertEqual(self.inspect().state,SuccessionState.VERIFIED_INFORMATIONAL)

    def test_rotation_checkpoint_bound_to_independent_pin(self):
        self.saved()
        self.assertNotEqual(self.head,GENESIS)
        self.assertEqual(self.inspect().sequence,1)

    def test_restart_revalidates_old_signatures(self):
        self.f.saved()
        self.saved()
        db=sqlite3.connect(self.f.path)
        try:
            self.assertEqual(self.inspect(db=db).state,
                             SuccessionState.VERIFIED_INFORMATIONAL)
        finally:
            db.close()

    def test_future_signed_old_auditor_receipt_rejected_after_rotation(self):
        self.f.saved()
        self.saved()
        last_head=self.f.head
        p0=dict(self.f.receipts[0]["payload"])
        p1=dict(self.f.receipts[1]["payload"])
        for p in (p0,p1):
            p.update(notary_sequence=2,previous_notary_sha256=last_head,
                     observed_at=(self.effective+timedelta(minutes=1)).isoformat(),
                     expires_at=(self.effective+timedelta(minutes=10)).isoformat())
        notes=[]
        for i,p in enumerate((p0,p1)):
            raw=self.f.private[i].sign(
                NOTARY_DOMAIN+self.f.ids[i].encode()+b"\x00"+_canonical(p))
            notes.append({"payload":p,"auditor_id":self.f.ids[i],
                          "signature":encoded(raw)})
        bundle="c"*64
        for note in notes: note["payload"]["bundle_sha256"]=bundle
        notes=[]
        for i,p in enumerate((p0,p1)):
            raw=self.f.private[i].sign(
                NOTARY_DOMAIN+self.f.ids[i].encode()+b"\x00"+_canonical(p))
            notes.append({"payload":p,"auditor_id":self.f.ids[i],
                          "signature":encoded(raw)})
        evidence=_canonical({"version":1,"bundle_sha256":bundle,
                             "receipts":notes,"go13":"HOLD"})
        head=hashlib.sha256(_canonical({
            "version":1,"sequence":2,"previous_sha256":last_head,
            "evidence_sha256":hashlib.sha256(evidence).hexdigest(),
            "bundle_sha256":bundle,"go13":"HOLD"
        })).hexdigest()
        self.f.db.execute("""INSERT INTO rio_v72_notary
            (sequence,bundle_sha256,evidence_json,previous_sha256,head_sha256)
            VALUES(2,?,?,?,?)""",(bundle,evidence.decode(),last_head,head))
        self.f.db.commit()
        self.assertEqual(self.inspect(notary_seq=2,notary_head=head).state,
                         SuccessionState.BLOCKED)

    def test_missing_governor_signature_blocks(self):
        item=self.make_event()
        del item["signatures"][self.gids[1]]
        self.assertEqual(self.change(event=item).state,SuccessionState.BLOCKED)

    def test_forged_governor_signature_blocks(self):
        item=self.make_event()
        item["signatures"][self.gids[1]]="A"*86
        self.assertEqual(self.change(event=item).state,SuccessionState.BLOCKED)

    def test_untrusted_governor_root_blocks(self):
        self.assertEqual(self.change(governors={}).state,SuccessionState.BLOCKED)

    def test_governor_key_reuse_blocks(self):
        bad={x:self.gkeys[self.gids[0]] for x in self.gids}
        self.assertEqual(self.change(governors=bad).state,SuccessionState.BLOCKED)

    def test_old_auditor_key_cannot_be_its_governor(self):
        bad={self.gids[0]:self.f.roots[self.f.ids[0]],
             self.gids[1]:self.gkeys[self.gids[1]]}
        self.assertEqual(self.change(governors=bad).state,SuccessionState.BLOCKED)

    def test_same_auditor_key_under_new_name_rejected(self):
        keys=dict(self.newkeys)
        keys[self.newids[0]]=self.f.roots[self.f.ids[0]]
        self.assertEqual(self.change(event=self.make_event(keys=keys)).state,
                         SuccessionState.BLOCKED)

    def test_revoked_auditor_name_cannot_return(self):
        self.saved()
        extra_priv=Ed25519PrivateKey.generate()
        newkeys={self.f.ids[0]:extra_priv.public_key().public_bytes(
            Encoding.Raw,PublicFormat.Raw),
            "auditor-five":Ed25519PrivateKey.generate().public_key().public_bytes(
            Encoding.Raw,PublicFormat.Raw)}
        item=self.make_event(seq=2,previous=self.head,old=self.newids,
            new=(self.f.ids[0],"auditor-five"),keys=newkeys,
            effective=self.effective+timedelta(hours=1))
        self.assertEqual(self.change(event=item).state,SuccessionState.BLOCKED)

    def test_revoked_auditor_key_cannot_return_under_other_name(self):
        self.saved()
        keys={"auditor-five":self.f.roots[self.f.ids[0]],
              "auditor-six":Ed25519PrivateKey.generate().public_key().public_bytes(
                  Encoding.Raw,PublicFormat.Raw)}
        item=self.make_event(seq=2,previous=self.head,old=self.newids,
            new=("auditor-five","auditor-six"),keys=keys,
            effective=self.effective+timedelta(hours=1))
        self.assertEqual(self.change(event=item).state,SuccessionState.BLOCKED)

    def test_duplicate_rotation_rejected(self):
        self.saved()
        self.assertEqual(self.change().state,SuccessionState.BLOCKED)

    def test_old_roster_external_pin_rejected(self):
        self.saved()
        self.assertEqual(self.inspect(seq=0,head=GENESIS).state,SuccessionState.BLOCKED)

    def test_missing_external_head_pin_rejected(self):
        self.assertEqual(self.inspect(head="").state,SuccessionState.BLOCKED)

    def test_wrong_old_auditor_list_rejected(self):
        self.assertEqual(self.change(event=self.make_event(old=self.newids)).state,
                         SuccessionState.BLOCKED)

    def test_wrong_previous_head_rejected(self):
        self.assertEqual(self.change(event=self.make_event(previous="f"*64)).state,
                         SuccessionState.BLOCKED)

    def test_duplicate_new_auditor_identity_rejected(self):
        keys={self.newids[0]:self.newkeys[self.newids[0]]}
        item=self.make_event(new=(self.newids[0],self.newids[0]),keys=keys)
        self.assertEqual(self.change(event=item).state,SuccessionState.BLOCKED)

    def test_immutable_roster_update_rejected(self):
        self.saved()
        with self.assertRaises(sqlite3.IntegrityError):
            self.f.db.execute("UPDATE rio_v73_succession SET evidence_json='{}'")
        self.f.db.rollback()

    def test_deleted_roster_is_detected_from_pin(self):
        self.saved()
        self.f.db.execute("DROP TRIGGER rio_v73_no_delete")
        self.f.db.execute("DELETE FROM rio_v73_succession")
        self.f.db.commit()
        self.assertEqual(self.inspect().state,SuccessionState.BLOCKED)

    def test_changed_signed_roster_is_detected(self):
        self.saved()
        self.f.db.execute("DROP TRIGGER rio_v73_no_update")
        self.f.db.execute("UPDATE rio_v73_succession SET evidence_json='{}'")
        self.f.db.commit()
        self.assertEqual(self.inspect().state,SuccessionState.BLOCKED)

    def test_altered_notary_pin_rejected(self):
        self.f.saved()
        self.saved()
        self.assertEqual(self.inspect(notary_head="f"*64).state,SuccessionState.BLOCKED)

    def test_boolean_sequence_is_not_valid(self):
        self.assertEqual(self.inspect(seq=True).state,SuccessionState.BLOCKED)

    def test_no_succession_state_allows_execution(self):
        from visitcard_v73_auditor_succession import SuccessionReview
        for state in SuccessionState:
            result=SuccessionReview(state,())
            self.assertFalse(result.release_permitted)
            self.assertFalse(result.merge_permitted)
            self.assertFalse(result.activation_permitted)
            self.assertFalse(execution_permitted(result))
