"""RIO v8.7 transport witness succession and anti-rollback regressions."""
import base64
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_visitcard_v86_delivery_timing import V86DeliveryTimingTests
from visitcard_v74_trusted_time import _digest
from visitcard_v87_witness_succession import (
    DOMAIN, GENESIS, SCOPE, verify_transport_witness_succession,
    execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class V87WitnessSuccessionTests(unittest.TestCase):
    def setUp(self):
        self.v = V86DeliveryTimingTests(
            "test_independently_signed_delivery_and_receipt")
        self.v.setUp()
        self.addCleanup(self.v.doCleanups)
        self.initial_private = Ed25519PrivateKey.generate()
        self.initial_key = self.initial_private.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)
        self.initial_id = "initial-independent-transport-witness"
        self.event = self.transition(
            old_id=self.initial_id, old_private=self.initial_private,
            new_id=self.v.witness_id, new_private=self.v.key,
            sequence=1, previous=GENESIS)
        self.events = [self.event]
        self.head = self.head_of(self.events)
        self.pin = _digest(self.events)

    def transition(self, *, old_id, old_private, new_id,
                   new_private, sequence, previous):
        old_key = old_private.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)
        new_key = new_private.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)
        p = {
            "version":1,"scope":SCOPE,"sequence":sequence,
            "previous_sha256":previous,
            "old_witness_id":old_id,
            "old_public_key_hex":old_key.hex(),
            "new_witness_id":new_id,
            "new_public_key_hex":new_key.hex(),
            "go13":"HOLD",
        }
        msg = _canonical(p)
        return {
            "payload":p,
            "old_signature":encoded(old_private.sign(
                DOMAIN+old_id.encode()+b"\x00"+msg)),
            "new_signature":encoded(new_private.sign(
                DOMAIN+new_id.encode()+b"\x00"+msg)),
        }

    def head_of(self, events):
        current=GENESIS
        for seq,event in enumerate(events,1):
            current=_digest({"version":1,"sequence":seq,
                "previous_sha256":current,
                "transition_sha256":_digest(event),"go13":"HOLD"})
        return current

    def v86(self):
        return {
            "v85_parameters":self.v.v85(),
            "transport_witness_id":self.v.witness_id,
            "transport_witness_public_key":self.v.public,
            "dispatch_evidence":self.v.dispatch,
            "response_delivery_evidence":self.v.receipts,
            "independently_pinned_delivery_sha256":self.v.pin,
        }

    def check(self,**kw):
        events=kw.get("events",self.events)
        return verify_transport_witness_succession(
            v86_parameters=kw.get("v86",self.v86()),
            independently_pinned_initial_witness_id=kw.get(
                "initial_id",self.initial_id),
            independently_pinned_initial_public_key=kw.get(
                "initial_key",self.initial_key),
            succession_events=events,
            independently_pinned_sequence=kw.get("sequence",len(self.events)),
            independently_pinned_head_sha256=kw.get("head",self.head),
            independently_pinned_history_sha256=kw.get("pin",self.pin))

    def test_one_bilateral_successor_and_delivery(self):
        self.assertEqual(self.check(),(
            True,"VERIFIED_SUCCESSION_INFORMATIONAL_GO13_HOLD"))

    def test_empty_history_disallows_new_unpinned_witness(self):
        self.assertEqual(self.check(events=[],sequence=0,
            head=GENESIS,pin=_digest([]))[1],
            "TRANSPORT_WITNESS_NOT_LATEST_SUCCESSOR")

    def test_old_external_head_denied(self):
        self.assertEqual(self.check(head=GENESIS)[1],
                         "SUCCESSION_ROLLBACK_OR_SPLIT_VIEW")

    def test_history_pin_mismatch_denied(self):
        self.assertEqual(self.check(pin="c"*64)[1],
                         "SUCCESSION_INDEPENDENT_HISTORY_PIN_MISMATCH")

    def test_truncated_history_denied(self):
        self.assertFalse(self.check(events=[],sequence=1,
            pin=_digest([]))[0])

    def test_boolean_sequence_pin_denied(self):
        self.assertFalse(self.check(sequence=True)[0])

    def test_new_witness_signature_forged_denied(self):
        events=json.loads(json.dumps(self.events))
        events[0]["new_signature"]=events[0]["old_signature"]
        self.assertFalse(self.check(events=events,
            pin=_digest(events),head=self.head_of(events))[0])

    def test_old_witness_signature_forged_denied(self):
        events=json.loads(json.dumps(self.events))
        events[0]["old_signature"]=events[0]["new_signature"]
        self.assertFalse(self.check(events=events,
            pin=_digest(events),head=self.head_of(events))[0])

    def test_retroactive_previous_hash_change_denied(self):
        events=json.loads(json.dumps(self.events))
        events[0]["payload"]["previous_sha256"]="f"*64
        self.assertFalse(self.check(events=events,
            pin=_digest(events),head=self.head_of(events))[0])

    def test_reused_old_identity_denied(self):
        events=json.loads(json.dumps(self.events))
        events[0]["payload"]["new_witness_id"]=self.initial_id
        self.assertFalse(self.check(events=events,
            pin=_digest(events),head=self.head_of(events))[0])

    def test_reused_old_key_denied(self):
        events=json.loads(json.dumps(self.events))
        events[0]["payload"]["new_public_key_hex"]=self.initial_key.hex()
        self.assertFalse(self.check(events=events,
            pin=_digest(events),head=self.head_of(events))[0])

    def test_duplicated_transition_denied(self):
        events=self.events+self.events
        self.assertFalse(self.check(events=events,sequence=2,
            pin=_digest(events),head=self.head_of(events))[0])

    def test_transition_renumbering_denied(self):
        events=json.loads(json.dumps(self.events))
        events[0]["payload"]["sequence"]=2
        self.assertFalse(self.check(events=events,
            pin=_digest(events),head=self.head_of(events))[0])

    def test_initial_witness_reusing_sender_key_denied(self):
        keys=list(self.v.v85()["v82_parameters"]["sender_keys"].values())
        self.assertEqual(self.check(initial_key=keys[0])[1],
                         "INITIAL_WITNESS_NOT_INDEPENDENT")

    def test_untrusted_latest_witness_denied(self):
        params=self.v86()
        params["transport_witness_public_key"]=self.initial_key
        self.assertEqual(self.check(v86=params)[1],
                         "TRANSPORT_WITNESS_NOT_LATEST_SUCCESSOR")

    def test_new_successor_without_correct_transport_proof_denied(self):
        params=self.v86()
        params["independently_pinned_delivery_sha256"]="f"*64
        self.assertFalse(self.check(v86=params)[0])

    def test_go13_not_overridable(self):
        self.assertFalse(execution_permitted())
