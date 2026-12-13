"""RIO v8.3 durable recipient retention and archive conflict regressions."""
import base64
import json
import sqlite3
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from test_visitcard_v82_snapshot_readback import V82SnapshotReadbackTests
from visitcard_v74_trusted_time import _digest
from visitcard_v83_retention import (
    DOMAIN,GENESIS,SCOPE,initialize_retention_registry,
    record_durable_retention,inspect_retention_registry,execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class V83RetentionTests(unittest.TestCase):
    def setUp(self):
        self.v=V82SnapshotReadbackTests(
            "test_exact_frozen_snapshot_with_two_receipts")
        self.v.setUp()
        self.addCleanup(self.v.doCleanups)
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        initialize_retention_registry(self.db)
        self.seq=0
        self.head=GENESIS
        self.claims=self.claim_pair()

    def v82(self,bundle=None):
        v=self.v
        return dict(
            handoff_db=v.f.target,
            handoff_bundle=v.f.bundle if bundle is None else bundle,
            pinned_handoff_sequence=v.f.seq,
            pinned_handoff_head_sha256=v.f.head,
            sender_keys=v.f.sender_keys,
            recipient_keys=v.f.rec_keys,
            pinned_source_sequence=v.f.f.seq,
            pinned_source_head_sha256=v.f.f.head,
            frozen_snapshot=v.raw,
            delivered_copies=v.copies,
            readback_receipts=v.receipts,
            independently_pinned_readbacks_sha256=v.pin,
        )

    def claim_pair(self,transfer="transfer-001",epoch=1):
        output=[]
        for name,key in self.v.f.rec_priv.items():
            p={"version":1,"scope":SCOPE,"recipient_id":name,
               "transfer_id":transfer,"source_sequence":self.v.f.f.seq,
               "source_head_sha256":self.v.f.f.head,
               "snapshot_sha256":_digest(json.loads(self.v.raw)),
               "snapshot_size":len(self.v.raw),
               "retention_epoch":epoch,"go13":"HOLD"}
            output.append({"payload":p,"signature":encoded(
                key.sign(DOMAIN+name.encode()+b"\x00"+_canonical(p)))})
        return output

    def append(self,**kw):
        return record_durable_retention(
            self.db,v82_parameters=kw.get("v82",self.v82()),
            retention_claims=kw.get("claims",self.claims),
            pinned_sequence=kw.get("seq",self.seq),
            pinned_head_sha256=kw.get("head",self.head))

    def saved(self):
        result=self.append()
        self.assertTrue(result[0],result)
        self.seq,self.head=result[2:]
        return result

    def inspect(self,**kw):
        return inspect_retention_registry(
            self.db,recipient_keys=self.v.f.rec_keys,
            pinned_sequence=kw.get("seq",self.seq),
            pinned_head_sha256=kw.get("head",self.head))

    def test_exact_dual_retention_is_recorded_hold(self):
        self.assertEqual(self.saved()[1],"RECORDED_QUARANTINED_GO13_HOLD")
        self.assertEqual(self.inspect(),
                         (True,"VERIFIED_INFORMATIONAL_GO13_HOLD"))

    def test_duplicate_transfer_replay_denied(self):
        self.saved()
        self.assertEqual(self.append()[1],"RETENTION_REPLAY_BLOCKED")

    def test_missing_recipient_denied(self):
        self.assertFalse(self.append(claims=self.claims[:1])[0])

    def test_duplicate_recipient_denied(self):
        self.assertFalse(self.append(claims=[self.claims[0]]*2)[0])

    def test_forged_recipient_signature_denied(self):
        claims=json.loads(json.dumps(self.claims))
        claims[0]["signature"]=claims[1]["signature"]
        self.assertFalse(self.append(claims=claims)[0])

    def test_mutated_snapshot_digest_denied(self):
        claims=json.loads(json.dumps(self.claims))
        claims[0]["payload"]["snapshot_sha256"]="a"*64
        self.assertFalse(self.append(claims=claims)[0])

    def test_wrong_transfer_identity_denied(self):
        claims=json.loads(json.dumps(self.claims))
        claims[0]["payload"]["transfer_id"]="wrong-transfer"
        self.assertFalse(self.append(claims=claims)[0])

    def test_stale_cas_denied(self):
        self.saved()
        self.assertEqual(self.append(seq=0,head=GENESIS)[1],
                         "RETENTION_CAS_OR_REGISTER_INVALID")

    def test_readback_failure_cannot_create_retention(self):
        params=self.v82()
        params["pinned_handoff_head_sha256"]="f"*64
        self.assertFalse(self.append(v82=params)[0])

    def test_truncated_registry_detected(self):
        self.saved()
        self.db.execute("DROP TRIGGER rio_v83_no_delete")
        self.db.execute("DELETE FROM rio_v83_retention")
        self.db.commit()
        self.assertEqual(self.inspect()[1],"RETENTION_ROLLBACK_OR_CONFLICT")

    def test_immutable_trigger_blocks_update(self):
        self.saved()
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(
                "UPDATE rio_v83_retention SET signed_json='{}'")
        self.db.rollback()

    def test_wrong_head_pin_detected(self):
        self.saved()
        self.assertEqual(self.inspect(head="b"*64)[1],
                         "RETENTION_ROLLBACK_OR_CONFLICT")

    def test_boolean_sequence_pin_denied(self):
        self.assertFalse(self.inspect(seq=True)[0])

    def test_conflicting_archived_copy_detected_after_tampering(self):
        self.saved()
        self.db.execute("DROP TRIGGER rio_v83_no_update")
        raw=self.db.execute(
            "SELECT signed_json FROM rio_v83_retention").fetchone()[0]
        record=json.loads(raw)
        record["snapshot_sha256"]="c"*64
        self.db.execute("UPDATE rio_v83_retention SET signed_json=?",
                        (_canonical(record).decode(),))
        self.db.commit()
        self.assertEqual(self.inspect()[1],"RETENTION_ROLLBACK_OR_CONFLICT")

    def test_malformed_snapshot_size_denied(self):
        claims=json.loads(json.dumps(self.claims))
        claims[0]["payload"]["snapshot_size"]=True
        self.assertFalse(self.append(claims=claims)[0])

    def test_historical_fork_stays_held(self):
        self.saved()
        self.assertFalse(execution_permitted())

    def test_empty_registry_genesis_valid(self):
        self.assertEqual(self.inspect(),
                         (True,"VERIFIED_INFORMATIONAL_GO13_HOLD"))
