"""RIO v9.9: dual gossip receipts and permanent conflict quarantine tests.

The preceding v9.8 verifier is mocked only to isolate v9.9's receipt
integrity, independent custody and immutable conflict ledger boundary.
"""
import base64
import copy
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from test_visitcard_v98_witness_gossip import V98WitnessGossipTests
from visitcard_v74_trusted_time import _digest
from visitcard_v91_publication_log import merkle_root
from visitcard_v99_receipt_registry import (
    DOMAIN,SCOPE,CONFLICT_SCOPE,GENESIS,
    verify_gossip_receipt_registry,execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(body):
    return base64.urlsafe_b64encode(body).rstrip(b"=").decode()


class V99ReceiptRegistryTests(unittest.TestCase):
    def setUp(self):
        self.f=V98WitnessGossipTests("test_two_independent_witness_histories")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.now=self.f.now
        self.private={
            "external-gossip-receipt-a":Ed25519PrivateKey.generate(),
            "external-gossip-receipt-b":Ed25519PrivateKey.generate(),
        }
        self.keys={name:key.public_key().public_bytes(
            Encoding.Raw,PublicFormat.Raw) for name,key in self.private.items()}
        self.receipts=self.make_receipts()
        self.records=self.flatten(self.receipts)
        self.conflicts=[]

    def v98(self):
        f=self.f
        heads=f.heads(f.histories)
        return dict(
            v97_parameters=f.v97(),
            independent_gossip_witnesses=f.keys,
            witnessed_histories=f.histories,
            independently_pinned_previous_histories=f.previous,
            independently_pinned_previous_heads=f.previous_pins,
            independently_pinned_gossip_history_sha256=heads[0],
            independently_pinned_gossip_root_sha256=heads[1],
            conflicting_observations=[],
            trusted_now=f.now,
        )

    def make_receipts(self):
        result={}
        for witness,history in self.f.histories.items():
            groups=[]
            for seq,item in enumerate(history,1):
                group=[]
                for name,key in self.private.items():
                    p={"version":1,"scope":SCOPE,"recipient_id":name,
                       "gossip_witness_id":witness,
                       "observation_sequence":seq,
                       "observation_sha256":_digest(item),
                       "observed_at":self.now.isoformat(),"go13":"HOLD"}
                    group.append({"payload":p,"signature":encoded(key.sign(
                        DOMAIN+name.encode()+b"\x00"+_canonical(p)))})
                groups.append(group)
            result[witness]=groups
        return result

    def flatten(self,receipts):
        return [
            {"witness_id":name,"sequence":seq,"receipts":group}
            for name in sorted(receipts)
            for seq,group in enumerate(receipts[name],1)
        ]

    def make_conflict(self,other_digest="f"*64):
        witness="external-gossip-witness-a"
        observation=self.f.histories[witness][0]
        return {
            "version":1,"scope":CONFLICT_SCOPE,"sequence":1,
            "previous_sha256":GENESIS,
            "gossip_witness_id":witness,
            "observation_sequence":1,
            "canonical_sha256":_digest(observation),
            "conflicting_sha256":other_digest,
            "status":"QUARANTINED","go13":"HOLD",
        }

    def check(self,*,mock_v98=True,**kw):
        receipts=kw.get("receipts",self.receipts)
        conflicts=kw.get("conflicts",self.conflicts)
        previous=kw.get("previous",[])
        records=self.flatten(receipts)
        args=dict(
            v98_parameters=kw.get("v98",self.v98()),
            receipt_authorities=kw.get("keys",self.keys),
            witnessed_receipts=receipts,
            independently_pinned_receipt_sha256=kw.get(
                "receipt_pin",_digest(records)),
            independently_pinned_receipt_merkle_root_sha256=kw.get(
                "receipt_root",merkle_root(records)),
            historical_conflict_ledger=conflicts,
            independently_pinned_previous_conflicts=previous,
            independently_pinned_previous_conflict_sha256=kw.get(
                "previous_pin",_digest(previous)),
            independently_pinned_conflict_head_sha256=kw.get(
                "conflict_head",_digest(conflicts[-1]) if conflicts else GENESIS),
            independently_pinned_conflict_merkle_root_sha256=kw.get(
                "conflict_root",merkle_root(conflicts)),
            trusted_now=self.now,
        )
        if mock_v98:
            with patch("visitcard_v99_receipt_registry.verify_independent_witness_gossip",
                       return_value=(True,"MOCKED_V98_UPSTREAM")):
                return verify_gossip_receipt_registry(**args)
        return verify_gossip_receipt_registry(**args)

    def test_two_independent_receipts_for_each_observation(self):
        self.assertEqual(self.check(),(
            True,"VERIFIED_GOSSIP_RECEIPTS_INFORMATIONAL_GO13_HOLD"))

    def test_missing_receipt_denied(self):
        receipts=copy.deepcopy(self.receipts)
        receipts["external-gossip-witness-a"][0].pop()
        self.assertEqual(self.check(receipts=receipts)[1],
                         "RECEIPT_DUAL_QUORUM_INCOMPLETE")

    def test_duplicate_receipt_authority_denied(self):
        receipts=copy.deepcopy(self.receipts)
        group=receipts["external-gossip-witness-a"][0]
        group[1]=copy.deepcopy(group[0])
        self.assertEqual(self.check(receipts=receipts)[1],
                         "RECEIPT_AUTHORITY_REPLAY_OR_DUPLICATE")

    def test_forged_receipt_signature_denied(self):
        receipts=copy.deepcopy(self.receipts)
        group=receipts["external-gossip-witness-a"][0]
        group[0]["signature"]=group[1]["signature"]
        self.assertFalse(self.check(receipts=receipts)[0])

    def test_receipt_subject_tampering_denied(self):
        receipts=copy.deepcopy(self.receipts)
        receipts["external-gossip-witness-a"][0][0][
            "payload"]["observation_sha256"]="f"*64
        self.assertFalse(self.check(receipts=receipts)[0])

    def test_witness_history_missing_denied(self):
        receipts=dict(self.receipts)
        receipts.pop("external-gossip-witness-a")
        self.assertEqual(self.check(receipts=receipts)[1],
                         "RECEIPT_WITNESS_COVERAGE_INCOMPLETE")

    def test_wrong_receipt_history_pin_denied(self):
        self.assertEqual(self.check(receipt_pin="f"*64)[1],
                         "INDEPENDENT_RECEIPT_HISTORY_PIN_MISMATCH")

    def test_wrong_receipt_merkle_pin_denied(self):
        self.assertEqual(self.check(receipt_root="f"*64)[1],
                         "INDEPENDENT_RECEIPT_HISTORY_PIN_MISMATCH")

    def test_receipt_authority_key_reuse_denied(self):
        keys=dict(self.keys)
        keys["external-gossip-receipt-a"]=self.f.keys[
            "external-gossip-witness-a"]
        self.assertEqual(self.check(keys=keys)[1],
                         "RECEIPT_AUTHORITY_INDEPENDENCE_INVALID")

    def test_duplicate_receipt_keys_denied(self):
        keys=dict(self.keys)
        keys["external-gossip-receipt-b"]=keys["external-gossip-receipt-a"]
        self.assertFalse(self.check(keys=keys)[0])

    def test_independently_anchored_conflict_remains_hold(self):
        conflict=self.make_conflict()
        self.assertEqual(self.check(conflicts=[conflict])[1],
                         "DURABLE_CONFLICT_QUARANTINE_HOLD")

    def test_historical_conflict_cannot_be_removed(self):
        conflict=self.make_conflict()
        self.assertEqual(self.check(previous=[conflict])[1],
                         "CONFLICT_HISTORY_ROLLBACK_OR_FORK")

    def test_historical_conflict_unchanged_keeps_hold(self):
        conflict=self.make_conflict()
        self.assertEqual(self.check(previous=[conflict],
            conflicts=[conflict])[1],"DURABLE_CONFLICT_QUARANTINE_HOLD")

    def test_conflict_record_wrong_previous_denied(self):
        conflict=self.make_conflict()
        conflict["previous_sha256"]="f"*64
        self.assertEqual(self.check(conflicts=[conflict])[1],
                         "CONFLICT_LEDGER_RECORD_INVALID")

    def test_conflict_record_cannot_mark_resolved(self):
        conflict=self.make_conflict()
        conflict["status"]="RESOLVED"
        self.assertEqual(self.check(conflicts=[conflict])[1],
                         "CONFLICT_LEDGER_RECORD_INVALID")

    def test_conflict_record_false_canonical_digest_denied(self):
        conflict=self.make_conflict()
        conflict["canonical_sha256"]="e"*64
        self.assertEqual(self.check(conflicts=[conflict])[1],
                         "CONFLICT_LEDGER_EVIDENCE_BINDING_INVALID")

    def test_conflict_record_no_real_difference_denied(self):
        conflict=self.make_conflict(
            _digest(self.f.histories["external-gossip-witness-a"][0]))
        self.assertFalse(self.check(conflicts=[conflict])[0])

    def test_conflict_merkle_pin_mismatch_denied(self):
        self.assertEqual(self.check(conflict_root="f"*64)[1],
                         "INDEPENDENT_CONFLICT_HEAD_PIN_MISMATCH")

    def test_v98_failure_propagates_denial(self):
        upstream=self.v98()
        upstream["independently_pinned_gossip_history_sha256"]="f"*64
        self.assertFalse(self.check(v98=upstream,mock_v98=False)[0])

    def test_never_grants_execution(self):
        self.assertFalse(execution_permitted())
