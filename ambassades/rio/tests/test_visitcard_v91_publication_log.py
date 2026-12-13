"""RIO v9.1 independent full-history Merkle log and checkpoint regressions."""
import base64
import json
from datetime import timedelta
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_visitcard_v90_publication_time import V90PublicationTimeTests
from visitcard_v74_trusted_time import _digest
from visitcard_v91_publication_log import (
    DOMAIN, SCOPE, EMPTY_ROOT, merkle_root,
    verify_publication_log_checkpoint, execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class V91PublicationLogTests(unittest.TestCase):
    def setUp(self):
        self.f=V90PublicationTimeTests(
            "test_two_publishers_and_two_time_authorities")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.log=list(self.f.publications)
        self.previous=[]
        self.private={
            "external-log-observer-a":Ed25519PrivateKey.generate(),
            "external-log-observer-b":Ed25519PrivateKey.generate(),
        }
        self.keys={name:key.public_key().public_bytes(
            Encoding.Raw,PublicFormat.Raw) for name,key in self.private.items()}
        self.checkpoints=self.sign_checkpoints()
        self.pin=self.pin_of(self.checkpoints,self.log)

    def v90(self):
        return dict(
            v89_parameters=self.f.v89(),
            publication_witnesses=self.f.publication_keys,
            root_publication_receipts=self.f.publications,
            independently_pinned_publications_sha256=_digest(self.f.publications),
            time_authorities=self.f.time_keys,
            transition_time_attestations=self.f.attestations,
            independently_pinned_time_attestations_sha256=_digest(
                self.f.attestations),
            trusted_now=self.f.f.f.now,
        )

    def sign_checkpoints(self,log=None,prior=None,observed=None):
        items=self.log if log is None else log
        old=self.previous if prior is None else prior
        at=(self.f.f.f.now if observed is None else observed).isoformat()
        result=[]
        for name,key in self.private.items():
            p={"version":1,"scope":SCOPE,"signer_id":name,
               "tree_size":len(items),
               "tree_root_sha256":merkle_root(items),
               "predecessor_size":len(old),
               "predecessor_root_sha256":merkle_root(old),
               "publication_sha256":_digest(self.f.publications),
               "time_evidence_sha256":_digest(self.f.attestations),
               "observed_at":at,"go13":"HOLD"}
            result.append({"payload":p,"signature":encoded(key.sign(
                DOMAIN+name.encode()+b"\x00"+_canonical(p)))})
        return result

    def pin_of(self,notes,log):
        return _digest({"checkpoint_attestations":notes,
                        "tree_root_sha256":merkle_root(log),"go13":"HOLD"})

    def check(self,**kw):
        items=kw.get("log",self.log)
        prior=kw.get("prior",self.previous)
        notes=kw.get("checkpoints",self.checkpoints)
        return verify_publication_log_checkpoint(
            v90_parameters=kw.get("v90",self.v90()),
            independently_pinned_previous_leaves=prior,
            published_leaves=items,
            independently_pinned_previous_size=kw.get("prior_size",len(prior)),
            independently_pinned_previous_root_sha256=kw.get(
                "prior_root",merkle_root(prior)),
            checkpoint_witness_keys=kw.get("keys",self.keys),
            checkpoint_attestations=notes,
            independently_pinned_checkpoint_sha256=kw.get("pin",self.pin),
            trusted_now=kw.get("now",self.f.f.f.now),
            rfc3161_token=kw.get("rfc3161",None))

    def test_signed_full_history_checkpoint(self):
        self.assertEqual(self.check(),(
            True,"VERIFIED_FULL_HISTORY_LOG_INFORMATIONAL_GO13_HOLD"))

    def test_empty_tree_root_is_sha256_empty(self):
        self.assertEqual(merkle_root([]),EMPTY_ROOT)

    def test_merkle_root_changes_with_order(self):
        self.assertNotEqual(merkle_root([1,2]),merkle_root([2,1]))

    def test_valid_existing_prefix(self):
        prior=self.log[:1]
        notes=self.sign_checkpoints(prior=prior)
        self.assertTrue(self.check(prior=prior,checkpoints=notes,
            pin=self.pin_of(notes,self.log))[0])

    def test_mutated_previous_prefix_denied(self):
        prior=[{"tampered":True}]
        self.assertEqual(self.check(prior=prior)[1],
                         "PUBLICATION_LOG_FORK_OR_ROLLBACK")

    def test_wrong_previous_anchor_denied(self):
        self.assertEqual(self.check(prior_root="f"*64)[1],
                         "UNTRUSTED_PREVIOUS_LOG_ANCHOR")

    def test_missing_published_leaf_denied(self):
        self.assertFalse(self.check(log=[])[0])

    def test_mutated_published_leaf_denied(self):
        items=json.loads(json.dumps(self.log))
        items[0][0]["signature"]="x"
        self.assertFalse(self.check(log=items)[0])

    def test_missing_second_checkpoint_witness_denied(self):
        notes=self.checkpoints[:1]
        self.assertFalse(self.check(checkpoints=notes,
            pin=self.pin_of(notes,self.log))[0])

    def test_duplicate_witness_denied(self):
        notes=[self.checkpoints[0],self.checkpoints[0]]
        self.assertFalse(self.check(checkpoints=notes,
            pin=self.pin_of(notes,self.log))[0])

    def test_forged_signature_denied(self):
        notes=json.loads(json.dumps(self.checkpoints))
        notes[0]["signature"]=notes[1]["signature"]
        self.assertFalse(self.check(checkpoints=notes,
            pin=self.pin_of(notes,self.log))[0])

    def test_wrong_root_in_signed_checkpoint_denied(self):
        notes=json.loads(json.dumps(self.checkpoints))
        notes[0]["payload"]["tree_root_sha256"]="f"*64
        self.assertFalse(self.check(checkpoints=notes,
            pin=self.pin_of(notes,self.log))[0])

    def test_wrong_checkpoint_pin_denied(self):
        self.assertEqual(self.check(pin="f"*64)[1],
                         "INDEPENDENT_LOG_CHECKPOINT_PIN_MISMATCH")

    def test_reused_checkpoint_witness_key_denied(self):
        keys=dict(self.keys)
        keys["external-log-observer-b"]=keys["external-log-observer-a"]
        self.assertEqual(self.check(keys=keys)[1],
                         "LOG_WITNESS_INDEPENDENCE_INVALID")

    def test_time_witness_key_reuse_denied(self):
        keys=dict(self.keys)
        keys["external-log-observer-a"]=self.f.time_keys[
            "external-time-authority-a"]
        self.assertFalse(self.check(keys=keys)[0])

    def test_expired_checkpoint_denied(self):
        notes=self.sign_checkpoints(
            observed=self.f.f.f.now-timedelta(minutes=10))
        self.assertFalse(self.check(checkpoints=notes,
            pin=self.pin_of(notes,self.log))[0])

    def test_future_checkpoint_denied(self):
        notes=self.sign_checkpoints(
            observed=self.f.f.f.now+timedelta(seconds=45))
        self.assertFalse(self.check(checkpoints=notes,
            pin=self.pin_of(notes,self.log))[0])

    def test_rfc3161_bytes_not_accepted_without_crypto_verifier(self):
        self.assertEqual(self.check(rfc3161=b"untrusted-tsa")[1],
                         "RFC3161_EXTERNAL_CRYPTOGRAPHIC_VERIFICATION_REQUIRED")

    def test_boolean_prefix_size_denied(self):
        self.assertFalse(self.check(prior_size=True)[0])

    def test_v90_invalid_subject_denied(self):
        params=self.v90()
        params["independently_pinned_publications_sha256"]="f"*64
        self.assertFalse(self.check(v90=params)[0])

    def test_execution_never_permitted(self):
        self.assertFalse(execution_permitted())
