"""RIO v8.4 historical retention challenge negative regressions."""
import base64
import hashlib
import json
import sqlite3
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from test_visitcard_v83_retention import V83RetentionTests
from visitcard_v74_trusted_time import _digest
from visitcard_v84_retention_challenge import (
    DOMAIN,GENESIS,SCOPE,initialize_challenge_register,
    record_independent_challenge,inspect_challenge_register,
    execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class V84RetentionChallengeTests(unittest.TestCase):
    def setUp(self):
        self.v=V83RetentionTests("test_exact_dual_retention_is_recorded_hold")
        self.v.setUp()
        self.addCleanup(self.v.doCleanups)
        self.v.saved()
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        initialize_challenge_register(self.db)
        self.seq=0
        self.head=GENESIS
        self.evidence=self.make_evidence()
        self.pin=_digest(self.evidence)

    def make_evidence(self,nonce="1"*64,offset=0,length=32):
        origin=self.v.v
        raw=origin.raw
        ch={"nonce":nonce,"transfer_id":origin.f.bundle["payload"]["transfer_id"],
            "source_head_sha256":origin.f.f.head,
            "snapshot_sha256":_digest(json.loads(raw)),
            "offset":offset,"length":length,"go13":"HOLD"}
        sample=hashlib.sha256(raw[offset:offset+length]).hexdigest()
        notes=[]
        for name,key in origin.f.rec_priv.items():
            p={"version":1,"scope":SCOPE,"recipient_id":name,
               "challenge_nonce":nonce,"transfer_id":ch["transfer_id"],
               "source_head_sha256":ch["source_head_sha256"],
               "snapshot_sha256":ch["snapshot_sha256"],
               "offset":offset,"length":length,"sample_sha256":sample,
               "go13":"HOLD"}
            notes.append({"payload":p,"signature":encoded(key.sign(
                DOMAIN+name.encode()+b"\x00"+_canonical(p)))})
        return {"challenge":ch,"responses":notes}

    def params(self):
        return self.v.v82()

    def record(self,**kw):
        evidence=kw.get("evidence",self.evidence)
        return record_independent_challenge(
            self.db,v82_parameters=kw.get("v82",self.params()),
            retention_db=self.v.db,
            pinned_retention_sequence=kw.get("retention_seq",self.v.seq),
            pinned_retention_head_sha256=kw.get("retention_head",self.v.head),
            evidence=evidence,
            independently_pinned_challenge_sha256=kw.get("pin",self.pin),
            pinned_sequence=kw.get("seq",self.seq),
            pinned_head_sha256=kw.get("head",self.head))

    def saved(self):
        result=self.record()
        self.assertTrue(result[0],result)
        self.seq,self.head=result[2:]
        return result

    def inspect(self,**kw):
        return inspect_challenge_register(
            self.db,recipient_keys=self.v.v.f.rec_keys,
            frozen_snapshot=self.v.v.raw,
            pinned_sequence=kw.get("seq",self.seq),
            pinned_head_sha256=kw.get("head",self.head))

    def test_valid_dual_challenge_recorded_under_hold(self):
        self.assertEqual(self.saved()[1],"RECORDED_QUARANTINED_GO13_HOLD")
        self.assertEqual(self.inspect(),
                         (True,"VERIFIED_INFORMATIONAL_GO13_HOLD"))

    def test_challenge_nonce_replay_denied(self):
        self.saved()
        self.assertEqual(self.record()[1],"CHALLENGE_NONCE_REPLAY")

    def test_new_independent_challenge_accepted(self):
        self.saved()
        ev=self.make_evidence(nonce="2"*64,offset=4,length=16)
        result=self.record(evidence=ev,pin=_digest(ev))
        self.assertTrue(result[0],result)

    def test_missing_recipient_response_denied(self):
        ev=json.loads(json.dumps(self.evidence))
        ev["responses"].pop()
        self.assertFalse(self.record(evidence=ev,pin=_digest(ev))[0])

    def test_duplicate_recipient_denied(self):
        ev=json.loads(json.dumps(self.evidence))
        ev["responses"][1]=ev["responses"][0]
        self.assertFalse(self.record(evidence=ev,pin=_digest(ev))[0])

    def test_forged_signature_denied(self):
        ev=json.loads(json.dumps(self.evidence))
        ev["responses"][0]["signature"]=ev["responses"][1]["signature"]
        self.assertFalse(self.record(evidence=ev,pin=_digest(ev))[0])

    def test_unsigned_challenge_nonce_substitution_denied(self):
        ev=json.loads(json.dumps(self.evidence))
        ev["challenge"]["nonce"]="3"*64
        self.assertFalse(self.record(evidence=ev,pin=_digest(ev))[0])

    def test_wrong_sample_hash_denied(self):
        ev=json.loads(json.dumps(self.evidence))
        ev["responses"][0]["payload"]["sample_sha256"]="f"*64
        self.assertFalse(self.record(evidence=ev,pin=_digest(ev))[0])

    def test_out_of_bounds_sample_denied(self):
        ev=self.make_evidence(length=len(self.v.v.raw)+1)
        self.assertFalse(self.record(evidence=ev,pin=_digest(ev))[0])

    def test_boolean_offset_denied(self):
        ev=self.make_evidence(offset=True)
        self.assertFalse(self.record(evidence=ev,pin=_digest(ev))[0])

    def test_zero_nonce_denied(self):
        ev=self.make_evidence(nonce="0"*64)
        self.assertFalse(self.record(evidence=ev,pin=_digest(ev))[0])

    def test_external_challenge_pin_mismatch_denied(self):
        self.assertEqual(self.record(pin="a"*64)[1],
                         "INDEPENDENT_CHALLENGE_PIN_MISMATCH")

    def test_stale_retention_head_denied(self):
        self.assertEqual(self.record(retention_head="f"*64)[1],
                         "RETENTION_NOT_VERIFIED")

    def test_stale_challenge_cas_denied(self):
        self.saved()
        ev=self.make_evidence(nonce="2"*64)
        self.assertEqual(self.record(evidence=ev,pin=_digest(ev),
            seq=0,head=GENESIS)[1],"CHALLENGE_CAS_OR_HISTORY_INVALID")

    def test_mutation_prevented_by_trigger(self):
        self.saved()
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute("UPDATE rio_v84_challenges SET evidence_json='{}'")
        self.db.rollback()

    def test_deleted_record_detected_by_external_pin(self):
        self.saved()
        self.db.execute("DROP TRIGGER rio_v84_no_delete")
        self.db.execute("DELETE FROM rio_v84_challenges")
        self.db.commit()
        self.assertEqual(self.inspect()[1],
                         "CHALLENGE_REGISTER_ROLLBACK_OR_CONFLICT")

    def test_wrong_terminal_head_detected(self):
        self.saved()
        self.assertFalse(self.inspect(head="b"*64)[0])

    def test_untrusted_receipt_cannot_activate(self):
        self.assertFalse(execution_permitted())
