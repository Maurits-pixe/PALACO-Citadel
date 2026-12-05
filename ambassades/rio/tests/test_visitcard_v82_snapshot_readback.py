"""RIO v8.2 frozen snapshot and recipient byte-readback regressions."""
import base64
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from test_visitcard_v81_signed_handoff import V81SignedHandoffTests
from visitcard_v74_trusted_time import _digest
from visitcard_v82_snapshot_readback import (
    READBACK_DOMAIN,READBACK_SCOPE,capture_frozen_snapshot,
    verify_dual_recipient_readback,execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class V82SnapshotReadbackTests(unittest.TestCase):
    def setUp(self):
        self.f=V81SignedHandoffTests("test_signed_handoff_records_quarantine")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.f.saved()
        ok,reason,raw=capture_frozen_snapshot(
            self.f.f.db,v79_parameters=self.f.f.baseline(),
            pinned_sequence=self.f.f.seq,
            pinned_head_sha256=self.f.f.head)
        self.assertTrue(ok,reason)
        self.raw=raw
        self.copies={name:raw for name in self.f.rec_keys}
        self.receipts=self.make_receipts()
        self.pin=self.pin_of(self.receipts)

    def pin_of(self,receipts):
        return _digest({"readback_receipts":receipts,
            "snapshot_sha256":_digest(json.loads(self.raw)),
            "handoff_sha256":_digest(self.f.bundle)})

    def make_receipts(self):
        payloads=[]
        for name,private in self.f.rec_priv.items():
            p={"version":1,"scope":READBACK_SCOPE,"signer_id":name,
               "transfer_id":self.f.bundle["payload"]["transfer_id"],
               "handoff_sha256":_digest(self.f.bundle),
               "snapshot_sha256":_digest(json.loads(self.raw)),
               "snapshot_size":len(self.raw),
               "source_sequence":self.f.f.seq,
               "source_head_sha256":self.f.f.head,
               "go13":"HOLD"}
            payloads.append({"payload":p,"signature":encoded(private.sign(
                READBACK_DOMAIN+name.encode()+b"\x00"+_canonical(p)))})
        return payloads

    def check(self,**kw):
        receipts=kw.get("receipts",self.receipts)
        return verify_dual_recipient_readback(
            handoff_db=self.f.target,
            handoff_bundle=kw.get("bundle",self.f.bundle),
            pinned_handoff_sequence=kw.get("handoff_seq",self.f.seq),
            pinned_handoff_head_sha256=kw.get("handoff_head",self.f.head),
            sender_keys=self.f.sender_keys,
            recipient_keys=self.f.rec_keys,
            pinned_source_sequence=kw.get("source_seq",self.f.f.seq),
            pinned_source_head_sha256=kw.get("source_head",self.f.f.head),
            frozen_snapshot=kw.get("raw",self.raw),
            delivered_copies=kw.get("copies",self.copies),
            readback_receipts=receipts,
            independently_pinned_readbacks_sha256=kw.get("pin",self.pin))

    def test_exact_frozen_snapshot_with_two_receipts(self):
        self.assertEqual(self.check(),(True,"VERIFIED_READBACK_INFORMATIONAL_GO13_HOLD"))

    def test_capture_is_exact_canonical_snapshot(self):
        self.assertEqual(_canonical(json.loads(self.raw)),self.raw)

    def test_readback_source_modification_denied(self):
        changed=self.raw.replace(b"FORK_INCIDENT",b"FORK_INCIDENT_TAMPER")
        self.assertFalse(self.check(raw=changed)[0])

    def test_readback_whitespace_equivocation_denied(self):
        self.assertFalse(self.check(raw=self.raw+b" ")[0])

    def test_changed_recipient_bytes_denied(self):
        copies=dict(self.copies)
        copies["independent-recipient-a"]=self.raw+b" "
        self.assertEqual(self.check(copies=copies)[1],
                         "RECIPIENT_SNAPSHOT_DIVERGENCE")

    def test_second_recipient_receives_different_bytes_denied(self):
        copies=dict(self.copies)
        copies["independent-recipient-b"]=self.raw[:-1]
        self.assertFalse(self.check(copies=copies)[0])

    def test_missing_second_recipient_denied(self):
        copies={"independent-recipient-a":self.raw}
        self.assertFalse(self.check(copies=copies)[0])

    def test_missing_second_readback_signature_denied(self):
        notes=self.receipts[:1]
        self.assertFalse(self.check(receipts=notes,pin=self.pin_of(notes))[0])

    def test_duplicate_readback_recipient_denied(self):
        notes=[self.receipts[0],self.receipts[0]]
        self.assertFalse(self.check(receipts=notes,pin=self.pin_of(notes))[0])

    def test_forged_readback_signature_denied(self):
        notes=json.loads(json.dumps(self.receipts))
        notes[0]["signature"]=notes[1]["signature"]
        self.assertFalse(self.check(receipts=notes,pin=self.pin_of(notes))[0])

    def test_wrong_transfer_id_denied(self):
        notes=json.loads(json.dumps(self.receipts))
        notes[0]["payload"]["transfer_id"]="transfer-other"
        self.assertFalse(self.check(receipts=notes,pin=self.pin_of(notes))[0])

    def test_wrong_source_head_denied(self):
        self.assertFalse(self.check(source_head="a"*64)[0])

    def test_stale_handoff_head_denied(self):
        self.assertFalse(self.check(handoff_head="f"*64)[0])

    def test_boolean_source_sequence_denied(self):
        self.assertFalse(self.check(source_seq=True)[0])

    def test_unpinned_readback_reorder_denied(self):
        notes=list(reversed(self.receipts))
        self.assertEqual(self.check(receipts=notes)[1],
                         "INDEPENDENT_READBACK_PIN_MISMATCH")

    def test_handoff_bundle_not_registered_denied(self):
        alternate=self.f.make_bundle("different-transfer")
        self.assertFalse(self.check(bundle=alternate)[0])

    def test_capture_rejects_stale_source_pin(self):
        self.assertFalse(capture_frozen_snapshot(self.f.f.db,
            v79_parameters=self.f.f.baseline(),
            pinned_sequence=self.f.f.seq,
            pinned_head_sha256="b"*64)[0])

    def test_execution_never_permitted(self):
        self.assertFalse(execution_permitted())
