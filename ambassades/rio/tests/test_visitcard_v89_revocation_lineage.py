"""RIO v8.9 signed revocation root and historical time regressions."""
import base64
import json
from datetime import timedelta
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from test_visitcard_v88_external_checkpoint import V88ExternalCheckpointTests
from visitcard_v74_trusted_time import _digest
from visitcard_v89_revocation_lineage import (
    ROOT_DOMAIN,TIME_DOMAIN,ROOT_SCOPE,TIME_SCOPE,
    verify_authenticated_revocation_lineage,execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class V89RevocationLineageTests(unittest.TestCase):
    def setUp(self):
        self.f=V88ExternalCheckpointTests(
            "test_two_independent_observers_and_anchored_state")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.authority_id="independent-revocation-authority"
        self.authority_private=Ed25519PrivateKey.generate()
        self.authority_key=self.authority_private.public_key().public_bytes(
            Encoding.Raw,PublicFormat.Raw)
        self.witness_private={
            "independent-time-witness-a":Ed25519PrivateKey.generate(),
            "independent-time-witness-b":Ed25519PrivateKey.generate(),
        }
        self.witness_keys={
            name:key.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
            for name,key in self.witness_private.items()}
        self.root=self.sign_root()
        self.times=self.sign_times()
        self.time_pin=_digest(self.times)

    def v88(self,revocations=None,attestations=None):
        rev=self.f.revocations if revocations is None else revocations
        notes=self.f.attestations if attestations is None else attestations
        return dict(
            v87_parameters=self.f.v87(),
            independent_observers=self.f.observers,
            checkpoint_attestations=notes,
            historical_revocations=rev,
            independently_pinned_revocations_sha256=_digest(rev),
            independently_pinned_checkpoint_sha256=self.f.pin_of(notes,rev),
            trusted_now=self.f.now,
        )

    def sign_root(self,rev=None,observed=None):
        revocations=self.f.revocations if rev is None else rev
        at=(self.f.now if observed is None else observed).isoformat()
        p={"version":1,"scope":ROOT_SCOPE,"authority_id":self.authority_id,
           "sequence":1,"previous_sha256":"0"*64,
           "revocations_sha256":_digest(revocations),
           "effective_at":at,"go13":"HOLD"}
        return {"payload":p,"signature":encoded(
            self.authority_private.sign(
                ROOT_DOMAIN+self.authority_id.encode()+b"\x00"+_canonical(p)))}

    def sign_times(self,observed=None):
        at=(self.f.now-timedelta(seconds=10)
            if observed is None else observed).isoformat()
        proof_groups=[]
        for i,event in enumerate(self.f.f.events,1):
            notes=[]
            for name,key in self.witness_private.items():
                p={"version":1,"scope":TIME_SCOPE,"signer_id":name,
                   "sequence":i,"transition_sha256":_digest(event),
                   "previous_root_sha256":self.f.f.initial_key.hex(),
                   "observed_at":at,"go13":"HOLD"}
                notes.append({"payload":p,"signature":encoded(key.sign(
                    TIME_DOMAIN+name.encode()+b"\x00"+_canonical(p)))})
            proof_groups.append(notes)
        return proof_groups

    def check(self,**kw):
        roots=kw.get("roots",[self.root])
        times=kw.get("times",self.times)
        return verify_authenticated_revocation_lineage(
            v88_parameters=kw.get("v88",self.v88()),
            revocation_authority_id=self.authority_id,
            revocation_authority_public_key=kw.get(
                "authority_key",self.authority_key),
            signed_revocation_roots=roots,
            independently_pinned_root_sha256=kw.get("root_pin",_digest(self.root)),
            independent_time_witnesses=kw.get("witness_keys",self.witness_keys),
            witnessed_transitions=times,
            independently_pinned_time_evidence_sha256=kw.get(
                "time_pin",self.time_pin),
            trusted_now=kw.get("now",self.f.now))

    def test_signed_root_and_bilateral_historical_time(self):
        self.assertEqual(self.check(),(
            True,"VERIFIED_REVOCATION_AND_TIME_INFORMATIONAL_GO13_HOLD"))

    def test_revocation_authority_signature_forged(self):
        roots=json.loads(json.dumps([self.root]))
        roots[0]["signature"]=self.times[0][0]["signature"]
        self.assertFalse(self.check(roots=roots,
            root_pin=_digest(roots[0]))[0])

    def test_root_digest_pin_mismatch(self):
        self.assertEqual(self.check(root_pin="f"*64)[1],
                         "SIGNED_REVOCATION_ROOT_MISMATCH")

    def test_revocation_root_subject_tampered(self):
        roots=json.loads(json.dumps([self.root]))
        roots[0]["payload"]["revocations_sha256"]="f"*64
        self.assertFalse(self.check(roots=roots,
            root_pin=_digest(roots[0]))[0])

    def test_duplicate_root_documents_denied(self):
        self.assertFalse(self.check(roots=[self.root,self.root])[0])

    def test_independent_authority_key_reuse_denied(self):
        self.assertEqual(self.check(
            authority_key=self.f.f.v.public)[1],
            "AUTHORITY_OR_WITNESS_INDEPENDENCE_INVALID")

    def test_witness_same_key_denied(self):
        keys=dict(self.witness_keys)
        keys["independent-time-witness-b"]=keys["independent-time-witness-a"]
        self.assertFalse(self.check(witness_keys=keys)[0])

    def test_missing_time_witness_denied(self):
        times=[self.times[0][:1]]
        self.assertFalse(self.check(times=times,
            time_pin=_digest(times))[0])

    def test_duplicate_time_witness_denied(self):
        times=[[self.times[0][0],self.times[0][0]]]
        self.assertFalse(self.check(times=times,
            time_pin=_digest(times))[0])

    def test_wrong_transition_digest_denied(self):
        times=json.loads(json.dumps(self.times))
        times[0][0]["payload"]["transition_sha256"]="f"*64
        self.assertFalse(self.check(times=times,
            time_pin=_digest(times))[0])

    def test_forged_time_witness_denied(self):
        times=json.loads(json.dumps(self.times))
        times[0][0]["signature"]=times[0][1]["signature"]
        self.assertFalse(self.check(times=times,
            time_pin=_digest(times))[0])

    def test_split_time_observations_denied(self):
        times=json.loads(json.dumps(self.times))
        name=times[0][0]["payload"]["signer_id"]
        p=dict(times[0][0]["payload"])
        p["observed_at"]=(self.f.now-timedelta(minutes=2)).isoformat()
        times[0][0]={"payload":p,"signature":encoded(
            self.witness_private[name].sign(
                TIME_DOMAIN+name.encode()+b"\x00"+_canonical(p)))}
        self.assertEqual(self.check(times=times,time_pin=_digest(times))[1],
                         "TRANSITION_TIME_WITNESS_SPLIT")

    def test_future_root_denied(self):
        root=self.sign_root(observed=self.f.now+timedelta(seconds=80))
        self.assertEqual(self.check(roots=[root],root_pin=_digest(root))[1],
                         "SIGNED_ROOT_TIME_OUTSIDE_WINDOW")

    def test_expired_root_denied(self):
        root=self.sign_root(observed=self.f.now-timedelta(minutes=10))
        self.assertFalse(self.check(roots=[root],root_pin=_digest(root))[0])

    def test_revoked_predecessor_cannot_sign_late_transition(self):
        transition=self.f.f.events[0]["payload"]
        old_id=transition["old_witness_id"]
        old_key=bytes.fromhex(transition["old_public_key_hex"])
        rev=[self.f.revoke(old_id,old_key,
            when=self.f.now-timedelta(minutes=1))]
        checkpoint=self.f.sign_checkpoint(rev)
        root=self.sign_root(rev=rev)
        result=self.check(v88=self.v88(rev,checkpoint),
            roots=[root],root_pin=_digest(root))
        self.assertEqual(result[1],"REVOKED_WITNESS_SIGNED_SUCCESSION")

    def test_unpinned_time_evidence_denied(self):
        self.assertEqual(self.check(time_pin="e"*64)[1],
                         "INDEPENDENT_TIME_EVIDENCE_PIN_MISMATCH")

    def test_truncated_transition_history_denied(self):
        self.assertFalse(self.check(times=[],time_pin=_digest([]))[0])

    def second_root(self,first):
        p={"version":1,"scope":ROOT_SCOPE,
           "authority_id":self.authority_id,"sequence":2,
           "previous_sha256":_digest(first),
           "revocations_sha256":_digest(self.f.revocations),
           "effective_at":self.f.now.isoformat(),"go13":"HOLD"}
        return {"payload":p,"signature":encoded(
            self.authority_private.sign(
                ROOT_DOMAIN+self.authority_id.encode()+b"\\x00"+_canonical(p)))}

    def test_two_linked_revocation_roots_accepted(self):
        older=self.sign_root(observed=self.f.now-timedelta(seconds=20))
        latest=self.second_root(older)
        self.assertTrue(self.check(roots=[older,latest],
            root_pin=_digest(latest))[0])

    def test_older_root_predecessor_substitution_denied(self):
        older=self.sign_root(observed=self.f.now-timedelta(seconds=20))
        latest=self.second_root(older)
        latest["payload"]["previous_sha256"]="f"*64
        self.assertFalse(self.check(roots=[older,latest],
            root_pin=_digest(latest))[0])

    def test_go13_immutable(self):
        self.assertFalse(execution_permitted())
