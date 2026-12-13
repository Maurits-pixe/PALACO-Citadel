"""RIO v8.1 independent dual-recipient handoff security regressions."""
import base64
import json
import sqlite3
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from test_visitcard_v80_fork_archive import V80ForkArchiveTests
from visitcard_v80_fork_archive import GENESIS as ARCHIVE_GENESIS
from visitcard_v81_signed_handoff import (
    DOMAIN,GENESIS,SCOPE,initialize_handoff_register,
    archive_snapshot_digest,register_incident_handoff,
    inspect_handoff_register,execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class V81SignedHandoffTests(unittest.TestCase):
    def setUp(self):
        self.f=V80ForkArchiveTests(
            "test_signed_conflicting_fork_archived_and_quarantined")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.f.saved()
        self.target=sqlite3.connect(":memory:")
        self.addCleanup(self.target.close)
        initialize_handoff_register(self.target)
        self.sender_priv=Ed25519PrivateKey.generate()
        self.rec_priv={
            name:Ed25519PrivateKey.generate()
            for name in ("independent-recipient-a","independent-recipient-b")
        }
        self.sender_id="independent-source-custodian"
        self.sender_keys={self.sender_id:
            self.sender_priv.public_key().public_bytes(
                Encoding.Raw,PublicFormat.Raw)}
        self.rec_keys={name:key.public_key().public_bytes(
            Encoding.Raw,PublicFormat.Raw)
            for name,key in self.rec_priv.items()}
        self.seq=0
        self.head=GENESIS
        self.bundle=self.make_bundle()

    def make_bundle(self,transfer_id="transfer-001",source_head=None,
                    archive_sha=None):
        p={
            "version":1,"scope":SCOPE,"transfer_id":transfer_id,
            "source_sequence":self.f.seq,
            "source_head_sha256":self.f.head if source_head is None else source_head,
            "archive_sha256":archive_snapshot_digest(self.f.db)
                if archive_sha is None else archive_sha,
            "sender_id":self.sender_id,
            "recipient_ids":list(self.rec_priv),
            "go13":"HOLD",
        }
        data=_canonical(p)
        return {
            "payload":p,
            "sender_signature":encoded(self.sender_priv.sign(
                DOMAIN+self.sender_id.encode()+b"\x00"+data)),
            "recipient_signatures":{name:encoded(private.sign(
                DOMAIN+name.encode()+b"\x00"+data))
                for name,private in self.rec_priv.items()},
        }

    def append(self,bundle=None,**kw):
        return register_incident_handoff(
            self.f.db,self.target,
            v79_parameters=self.f.baseline(),
            independently_pinned_source_sequence=kw.get("source_seq",self.f.seq),
            independently_pinned_source_head_sha256=kw.get("source_head",self.f.head),
            bundle=self.bundle if bundle is None else bundle,
            sender_keys=kw.get("sender_keys",self.sender_keys),
            recipient_keys=kw.get("recipient_keys",self.rec_keys),
            independently_pinned_register_sequence=kw.get("seq",self.seq),
            independently_pinned_register_head_sha256=kw.get("head",self.head))

    def saved(self,bundle=None):
        result=self.append(bundle)
        self.assertTrue(result[0],result)
        self.seq,self.head=result[2:]
        return result

    def inspect(self,**kw):
        return inspect_handoff_register(
            self.target,sender_keys=self.sender_keys,
            recipient_keys=self.rec_keys,
            independently_pinned_sequence=kw.get("seq",self.seq),
            independently_pinned_head_sha256=kw.get("head",self.head))

    def test_signed_handoff_records_quarantine(self):
        self.assertEqual(self.saved()[1],"RECORDED_QUARANTINED_GO13_HOLD")
        self.assertEqual(self.inspect(),
                         (True,"VERIFIED_INFORMATIONAL_GO13_HOLD"))

    def test_transfer_id_replay_denied(self):
        self.saved()
        self.assertEqual(self.append()[1],"TRANSFER_REPLAY_BLOCKED")

    def test_new_transfer_id_can_append_with_new_cas(self):
        self.saved()
        self.saved(self.make_bundle("transfer-002"))
        self.assertEqual(self.inspect(),
                         (True,"VERIFIED_INFORMATIONAL_GO13_HOLD"))

    def test_wrong_source_head_denied(self):
        self.assertFalse(self.append(self.make_bundle(source_head="a"*64))[0])

    def test_stale_independent_source_pin_denied(self):
        self.assertFalse(self.append(source_head=ARCHIVE_GENESIS)[0])

    def test_missing_recipient_signature_denied(self):
        altered=json.loads(json.dumps(self.bundle))
        del altered["recipient_signatures"]["independent-recipient-a"]
        self.assertFalse(self.append(altered)[0])

    def test_forged_sender_signature_denied(self):
        altered=json.loads(json.dumps(self.bundle))
        altered["sender_signature"]=altered[
            "recipient_signatures"]["independent-recipient-a"]
        self.assertFalse(self.append(altered)[0])

    def test_forged_recipient_signature_denied(self):
        altered=json.loads(json.dumps(self.bundle))
        altered["recipient_signatures"]["independent-recipient-b"]=(
            altered["recipient_signatures"]["independent-recipient-a"])
        self.assertFalse(self.append(altered)[0])

    def test_tampered_snapshot_binding_denied(self):
        self.assertFalse(self.append(
            self.make_bundle(archive_sha="b"*64))[0])

    def test_changed_evidence_after_signature_denied(self):
        altered=json.loads(json.dumps(self.bundle))
        altered["payload"]["transfer_id"]="transfer-002"
        self.assertFalse(self.append(altered)[0])

    def test_reused_key_is_denied(self):
        keys=dict(self.rec_keys)
        keys["independent-recipient-b"]=keys["independent-recipient-a"]
        self.assertFalse(self.append(recipient_keys=keys)[0])

    def test_stale_destination_cas_denied(self):
        self.saved()
        self.assertEqual(self.append(self.make_bundle("transfer-002"),
            seq=0,head=GENESIS)[1],"HANDOFF_REGISTER_ROLLBACK_OR_CONFLICT")

    def test_deleted_handoff_detected_by_independent_pin(self):
        self.saved()
        self.target.execute("DROP TRIGGER rio_v81_no_delete")
        self.target.execute("DELETE FROM rio_v81_handoffs")
        self.target.commit()
        self.assertEqual(self.inspect()[1],
                         "HANDOFF_REGISTER_ROLLBACK_OR_CONFLICT")

    def test_trigger_blocks_modification(self):
        self.saved()
        with self.assertRaises(sqlite3.IntegrityError):
            self.target.execute("UPDATE rio_v81_handoffs SET evidence_json='{}'")
        self.target.rollback()

    def test_plain_archive_without_verified_fork_denied(self):
        self.f.db.execute("DROP TRIGGER rio_v80_archive_no_delete")
        self.f.db.execute("DELETE FROM rio_v80_fork_archive")
        self.f.db.commit()
        self.assertFalse(self.append()[0])

    def test_invalid_external_pin_denied(self):
        self.assertFalse(self.inspect(head="invalid")[0])

    def test_false_boolean_sequence_denied(self):
        self.assertFalse(self.inspect(seq=True)[0])

    def test_no_production_permissions(self):
        self.assertFalse(execution_permitted())
