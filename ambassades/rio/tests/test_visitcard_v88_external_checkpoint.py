"""RIO v8.8 external checkpoint and historical revocation tests."""
import base64
import json
from datetime import timedelta
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from test_visitcard_v87_witness_succession import V87WitnessSuccessionTests
from visitcard_v74_trusted_time import _digest
from visitcard_v88_external_checkpoint import (
    DOMAIN, SCOPE, verify_external_transport_checkpoint,
    execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class V88ExternalCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f = V87WitnessSuccessionTests(
            "test_one_bilateral_successor_and_delivery")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.now=self.f.v.f.now
        self.private={
            "external-observer-a":Ed25519PrivateKey.generate(),
            "external-observer-b":Ed25519PrivateKey.generate(),
        }
        self.observers={
            name:key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
            for name,key in self.private.items()
        }
        self.revocations=[]
        self.attestations=self.sign_checkpoint()
        self.rev_pin=_digest(self.revocations)
        self.pin=self.pin_of(self.attestations,self.revocations)

    def v87(self):
        return dict(
            v86_parameters=self.f.v86(),
            independently_pinned_initial_witness_id=self.f.initial_id,
            independently_pinned_initial_public_key=self.f.initial_key,
            succession_events=self.f.events,
            independently_pinned_sequence=len(self.f.events),
            independently_pinned_head_sha256=self.f.head,
            independently_pinned_history_sha256=self.f.pin,
        )

    def sign_checkpoint(self,revocations=None,observed=None):
        rev=self.revocations if revocations is None else revocations
        at=(self.now if observed is None else observed).isoformat()
        result=[]
        for name,key in self.private.items():
            p={"version":1,"scope":SCOPE,"signer_id":name,
               "succession_sequence":len(self.f.events),
               "succession_head_sha256":self.f.head,
               "succession_history_sha256":self.f.pin,
               "delivery_sha256":self.f.v.pin,
               "revocations_sha256":_digest(rev),
               "observed_at":at,"go13":"HOLD"}
            result.append({"payload":p,"signature":encoded(
                key.sign(DOMAIN+name.encode()+b"\x00"+_canonical(p)))})
        return result

    def pin_of(self,attestations,revocations):
        return _digest({"checkpoint_attestations":attestations,
            "revocations_sha256":_digest(revocations),"go13":"HOLD"})

    def check(self,**kw):
        items=kw.get("revocations",self.revocations)
        notes=kw.get("attestations",self.attestations)
        return verify_external_transport_checkpoint(
            v87_parameters=kw.get("v87",self.v87()),
            independent_observers=kw.get("observers",self.observers),
            checkpoint_attestations=notes,
            historical_revocations=items,
            independently_pinned_revocations_sha256=kw.get(
                "rev_pin",_digest(items)),
            independently_pinned_checkpoint_sha256=kw.get("pin",self.pin),
            trusted_now=kw.get("now",self.now))

    def revoke(self,ident,key,when=None):
        return {"witness_id":ident,"public_key_hex":key.hex(),
            "effective_at":(self.now-timedelta(seconds=30)
                if when is None else when).isoformat(),
            "reason":"independent historical revocation"}

    def test_two_independent_observers_and_anchored_state(self):
        self.assertEqual(self.check(),(
            True,"VERIFIED_CHECKPOINT_INFORMATIONAL_GO13_HOLD"))

    def test_revoked_active_witness_at_dispatch_denied(self):
        rev=[self.revoke(self.f.v.witness_id,self.f.v.public)]
        notes=self.sign_checkpoint(rev)
        self.assertEqual(self.check(revocations=rev,attestations=notes,
            pin=self.pin_of(notes,rev))[1],
            "TRANSPORT_WITNESS_REVOKED_AT_DISPATCH")

    def test_revoked_old_witness_retains_historical_chain(self):
        rev=[self.revoke(self.f.initial_id,self.f.initial_key)]
        notes=self.sign_checkpoint(rev)
        self.assertEqual(self.check(revocations=rev,attestations=notes,
            pin=self.pin_of(notes,rev))[0],True)

    def test_revocation_after_dispatch_retains_historical_evidence(self):
        rev=[self.revoke(self.f.v.witness_id,self.f.v.public,
             when=self.now+timedelta(seconds=10))]
        notes=self.sign_checkpoint(rev)
        self.assertTrue(self.check(revocations=rev,attestations=notes,
            pin=self.pin_of(notes,rev))[0])

    def test_duplicate_revocation_denied(self):
        rev=[self.revoke(self.f.v.witness_id,self.f.v.public)]*2
        notes=self.sign_checkpoint(rev)
        self.assertFalse(self.check(revocations=rev,attestations=notes,
            pin=self.pin_of(notes,rev))[0])

    def test_unknown_revoked_key_denied(self):
        rev=[self.revoke(self.f.initial_id,b"a"*32)]
        notes=self.sign_checkpoint(rev)
        self.assertFalse(self.check(revocations=rev,attestations=notes,
            pin=self.pin_of(notes,rev))[0])

    def test_missing_second_external_witness_denied(self):
        notes=self.attestations[:1]
        self.assertFalse(self.check(attestations=notes,
            pin=self.pin_of(notes,[]))[0])

    def test_duplicate_external_witness_denied(self):
        notes=[self.attestations[0],self.attestations[0]]
        self.assertEqual(self.check(attestations=notes,
            pin=self.pin_of(notes,[]))[1],"CHECKPOINT_WITNESS_QUORUM_INVALID")

    def test_forged_external_signature_denied(self):
        notes=json.loads(json.dumps(self.attestations))
        notes[0]["signature"]=notes[1]["signature"]
        self.assertFalse(self.check(attestations=notes,
            pin=self.pin_of(notes,[]))[0])

    def test_observer_key_reuse_denied(self):
        keys=dict(self.observers)
        keys["external-observer-b"]=keys["external-observer-a"]
        self.assertEqual(self.check(observers=keys)[1],
                         "EXTERNAL_OBSERVER_ROOT_NOT_INDEPENDENT")

    def test_observer_using_transport_witness_key_denied(self):
        keys=dict(self.observers)
        keys["external-observer-a"]=self.f.v.public
        self.assertFalse(self.check(observers=keys)[0])

    def test_tampered_checkpoint_subject_denied(self):
        notes=json.loads(json.dumps(self.attestations))
        notes[0]["payload"]["delivery_sha256"]="f"*64
        self.assertFalse(self.check(attestations=notes,
            pin=self.pin_of(notes,[]))[0])

    def test_external_checkpoint_pin_denied(self):
        self.assertEqual(self.check(pin="f"*64)[1],
                         "EXTERNAL_CHECKPOINT_PIN_MISMATCH")

    def test_revocation_history_pin_denied(self):
        self.assertEqual(self.check(rev_pin="f"*64)[1],
                         "REVOCATION_HISTORY_PIN_MISMATCH")

    def test_old_checkpoint_time_denied(self):
        notes=self.sign_checkpoint(observed=self.now-timedelta(minutes=20))
        self.assertFalse(self.check(attestations=notes,
            pin=self.pin_of(notes,[]))[0])

    def test_future_checkpoint_time_denied(self):
        notes=self.sign_checkpoint(observed=self.now+timedelta(minutes=1))
        self.assertFalse(self.check(attestations=notes,
            pin=self.pin_of(notes,[]))[0])

    def test_boolean_succession_sequence_denied(self):
        notes=json.loads(json.dumps(self.attestations))
        notes[0]["payload"]["succession_sequence"]=True
        self.assertFalse(self.check(attestations=notes,
            pin=self.pin_of(notes,[]))[0])

    def test_go13_immutable(self):
        self.assertFalse(execution_permitted())
