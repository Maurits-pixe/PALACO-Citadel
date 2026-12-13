"""RIO v9.0 externally pinned publication and independent time tests."""
import base64
import json
from datetime import timedelta
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from test_visitcard_v89_revocation_lineage import V89RevocationLineageTests
from visitcard_v74_trusted_time import _digest
from visitcard_v90_publication_time import (
    PUB_DOMAIN,TIME_DOMAIN,PUB_SCOPE,TIME_SCOPE,
    verify_independent_publication_and_time,execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class V90PublicationTimeTests(unittest.TestCase):
    def setUp(self):
        self.f=V89RevocationLineageTests(
            "test_signed_root_and_bilateral_historical_time")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.publication_private={
            "external-publication-a":Ed25519PrivateKey.generate(),
            "external-publication-b":Ed25519PrivateKey.generate(),
        }
        self.time_private={
            "external-time-authority-a":Ed25519PrivateKey.generate(),
            "external-time-authority-b":Ed25519PrivateKey.generate(),
        }
        def pub(keys):
            return {name:key.public_key().public_bytes(
                Encoding.Raw,PublicFormat.Raw) for name,key in keys.items()}
        self.publication_keys=pub(self.publication_private)
        self.time_keys=pub(self.time_private)
        self.roots=[self.f.root]
        self.publications=self.make_publications()
        self.attestations=self.make_time_attestations()

    def v89(self):
        return dict(
            v88_parameters=self.f.v88(),
            revocation_authority_id=self.f.authority_id,
            revocation_authority_public_key=self.f.authority_key,
            signed_revocation_roots=self.roots,
            independently_pinned_root_sha256=_digest(self.roots[-1]),
            independent_time_witnesses=self.f.witness_keys,
            witnessed_transitions=self.f.times,
            independently_pinned_time_evidence_sha256=self.f.time_pin,
            trusted_now=self.f.f.now,
        )

    def make_publications(self,roots=None,observed=None):
        items=self.roots if roots is None else roots
        at=(self.f.f.now if observed is None else observed).isoformat()
        groups=[]
        previous="0"*64
        for seq,root in enumerate(items,1):
            receipts=[]
            for name,key in self.publication_private.items():
                p={"version":1,"scope":PUB_SCOPE,"signer_id":name,
                   "root_sequence":seq,"root_sha256":_digest(root),
                   "previous_root_sha256":previous,
                   "revocations_sha256":root["payload"]["revocations_sha256"],
                   "published_at":at,"go13":"HOLD"}
                receipts.append({"payload":p,"signature":encoded(key.sign(
                    PUB_DOMAIN+name.encode()+b"\x00"+_canonical(p)))})
            groups.append(receipts)
            previous=_digest(root)
        return groups

    def make_time_attestations(self,observed=None):
        at=(self.f.f.now-timedelta(seconds=10)
            if observed is None else observed).isoformat()
        groups=[]
        for seq,transition in enumerate(self.f.f.f.events,1):
            records=[]
            for name,key in self.time_private.items():
                p={"version":1,"scope":TIME_SCOPE,"signer_id":name,
                   "transition_sequence":seq,
                   "transition_sha256":_digest(transition),
                   "v89_time_evidence_sha256":_digest(self.f.times[seq-1]),
                   "attested_at":at,"go13":"HOLD"}
                records.append({"payload":p,"signature":encoded(key.sign(
                    TIME_DOMAIN+name.encode()+b"\x00"+_canonical(p)))})
            groups.append(records)
        return groups

    def check(self,**kw):
        publications=kw.get("publications",self.publications)
        attestations=kw.get("attestations",self.attestations)
        return verify_independent_publication_and_time(
            v89_parameters=kw.get("v89",self.v89()),
            publication_witnesses=kw.get("publication_keys",self.publication_keys),
            root_publication_receipts=publications,
            independently_pinned_publications_sha256=kw.get(
                "pub_pin",_digest(publications)),
            time_authorities=kw.get("time_keys",self.time_keys),
            transition_time_attestations=attestations,
            independently_pinned_time_attestations_sha256=kw.get(
                "time_pin",_digest(attestations)),
            trusted_now=kw.get("now",self.f.f.now))

    def test_two_publishers_and_two_time_authorities(self):
        self.assertEqual(self.check(),(
            True,"VERIFIED_PUBLICATION_AND_TIME_INFORMATIONAL_GO13_HOLD"))

    def test_missing_publication_witness_denied(self):
        items=[self.publications[0][:1]]
        self.assertFalse(self.check(publications=items)[0])

    def test_duplicate_publication_witness_denied(self):
        items=[[self.publications[0][0],self.publications[0][0]]]
        self.assertFalse(self.check(publications=items)[0])

    def test_forged_publication_signature_denied(self):
        items=json.loads(json.dumps(self.publications))
        items[0][0]["signature"]=items[0][1]["signature"]
        self.assertFalse(self.check(publications=items)[0])

    def test_wrong_publication_root_denied(self):
        items=json.loads(json.dumps(self.publications))
        items[0][0]["payload"]["root_sha256"]="f"*64
        self.assertFalse(self.check(publications=items)[0])

    def test_publication_before_root_effective_time_denied(self):
        items=self.make_publications(observed=self.f.f.now-timedelta(seconds=10))
        self.assertFalse(self.check(publications=items)[0])

    def test_publication_after_trusted_now_denied(self):
        items=self.make_publications(observed=self.f.f.now+timedelta(seconds=40))
        self.assertFalse(self.check(publications=items)[0])

    def test_missing_time_authority_denied(self):
        items=[self.attestations[0][:1]]
        self.assertFalse(self.check(attestations=items)[0])

    def test_duplicate_time_authority_denied(self):
        items=[[self.attestations[0][0],self.attestations[0][0]]]
        self.assertFalse(self.check(attestations=items)[0])

    def test_forged_time_authority_signature_denied(self):
        items=json.loads(json.dumps(self.attestations))
        items[0][0]["signature"]=items[0][1]["signature"]
        self.assertFalse(self.check(attestations=items)[0])

    def test_time_authority_backdating_denied(self):
        items=self.make_time_attestations(
            observed=self.f.f.now-timedelta(minutes=2))
        self.assertFalse(self.check(attestations=items)[0])

    def test_time_authority_future_denied(self):
        items=self.make_time_attestations(
            observed=self.f.f.now+timedelta(minutes=1))
        self.assertFalse(self.check(attestations=items)[0])

    def test_time_authority_binding_denied(self):
        items=json.loads(json.dumps(self.attestations))
        items[0][0]["payload"]["transition_sha256"]="f"*64
        self.assertFalse(self.check(attestations=items)[0])

    def test_publication_pin_mismatch_denied(self):
        self.assertEqual(self.check(pub_pin="f"*64)[1],
                         "INDEPENDENT_PUBLICATION_PIN_MISMATCH")

    def test_time_pin_mismatch_denied(self):
        self.assertEqual(self.check(time_pin="f"*64)[1],
                         "INDEPENDENT_TIME_AUTHORITY_PIN_MISMATCH")

    def test_reused_time_authority_key_denied(self):
        keys=dict(self.time_keys)
        keys["external-time-authority-b"]=keys["external-time-authority-a"]
        self.assertFalse(self.check(time_keys=keys)[0])

    def test_missing_root_publication_epoch_denied(self):
        self.assertFalse(self.check(publications=[])[0])

    def test_missing_transition_attestation_epoch_denied(self):
        self.assertFalse(self.check(attestations=[])[0])

    def test_v89_invalid_chain_denied(self):
        params=self.v89()
        params["independently_pinned_root_sha256"]="f"*64
        self.assertFalse(self.check(v89=params)[0])

    def test_no_production_permissions(self):
        self.assertFalse(execution_permitted())
