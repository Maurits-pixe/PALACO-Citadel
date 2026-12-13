"""RIO v8.5 independent issuance and time-bound response regression tests."""
import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat

from test_visitcard_v84_retention_challenge import V84RetentionChallengeTests
from visitcard_v74_trusted_time import _digest
from visitcard_v85_timed_issuance import (
    ISSUER_DOMAIN, RESPONSE_DOMAIN, ISSUER_SCOPE, RESPONSE_SCOPE,
    verify_timed_retention_challenge, execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class V85TimedIssuanceTests(unittest.TestCase):
    def setUp(self):
        self.v=V84RetentionChallengeTests(
            "test_valid_dual_challenge_recorded_under_hold")
        self.v.setUp()
        self.addCleanup(self.v.doCleanups)
        self.v.saved()
        self.now=datetime.now(timezone.utc).replace(microsecond=0)
        self.issuer_id="independent-challenge-issuer"
        self.issuer_private=Ed25519PrivateKey.generate()
        self.issuer_public=self.issuer_private.public_key().public_bytes(
            Encoding.Raw,PublicFormat.Raw)
        self.issued=self.sign_issue()
        self.responses=self.sign_responses()
        self.pin=self.pin_of(self.issued,self.responses)

    def sign_issue(self,start=None,end=None,nonce=None):
        p={"version":1,"scope":ISSUER_SCOPE,"issuer_id":self.issuer_id,
           "challenge_sha256":_digest(self.v.evidence),
           "challenge_nonce":nonce or self.v.evidence["challenge"]["nonce"],
           "issued_at":(self.now-timedelta(seconds=10)
                        if start is None else start).isoformat(),
           "expires_at":(self.now+timedelta(seconds=100)
                         if end is None else end).isoformat(),
           "go13":"HOLD"}
        return {"payload":p,"signature":encoded(self.issuer_private.sign(
            ISSUER_DOMAIN+self.issuer_id.encode()+b"\x00"+_canonical(p)))}

    def sign_responses(self,issued=None,observed=None):
        notes=[]
        issuance=self.issued if issued is None else issued
        at=(self.now-timedelta(seconds=2)
            if observed is None else observed).isoformat()
        for original in self.v.evidence["responses"]:
            signer=original["payload"]["recipient_id"]
            p={"version":1,"scope":RESPONSE_SCOPE,"signer_id":signer,
               "challenge_nonce":self.v.evidence["challenge"]["nonce"],
               "challenge_sha256":_digest(self.v.evidence),
               "issuance_sha256":_digest(issuance),
               "response_sha256":_digest(original),
               "observed_at":at,"go13":"HOLD"}
            private=self.v.v.v.f.rec_priv[signer]
            notes.append({"payload":p,"signature":encoded(private.sign(
                RESPONSE_DOMAIN+signer.encode()+b"\x00"+_canonical(p)))})
        return notes

    def pin_of(self,issued,notes):
        return _digest({"issued_challenge":issued,
            "timed_responses":notes,
            "challenge_sha256":_digest(self.v.evidence),
            "go13":"HOLD"})

    def check(self,**kw):
        return verify_timed_retention_challenge(
            v82_parameters=self.v.params(),
            retention_db=self.v.v.db,
            pinned_retention_sequence=kw.get("retention_seq",self.v.v.seq),
            pinned_retention_head_sha256=kw.get("retention_head",self.v.v.head),
            challenge_db=self.v.db,
            pinned_challenge_sequence=kw.get("challenge_seq",self.v.seq),
            pinned_challenge_head_sha256=kw.get("challenge_head",self.v.head),
            challenge_evidence=kw.get("challenge",self.v.evidence),
            issued_challenge=kw.get("issued",self.issued),
            issuer_id=self.issuer_id,
            issuer_public_key=kw.get("issuer_key",self.issuer_public),
            timed_responses=kw.get("responses",self.responses),
            trusted_now=kw.get("now",self.now),
            independently_pinned_v85_sha256=kw.get("pin",self.pin))

    def test_independent_issuer_and_dual_timed_responses(self):
        self.assertEqual(self.check(),(True,"VERIFIED_TIMED_INFORMATIONAL_GO13_HOLD"))

    def test_invalid_issuer_signature_fails_closed(self):
        issued=json.loads(json.dumps(self.issued))
        issued["signature"]=self.responses[0]["signature"]
        self.assertFalse(self.check(issued=issued,
            pin=self.pin_of(issued,self.responses))[0])

    def test_reused_issuer_key_fails_closed(self):
        public=self.v.v.v.f.rec_keys["independent-recipient-a"]
        self.assertEqual(self.check(issuer_key=public)[1],
                         "INDEPENDENT_ISSUER_ROOT_REQUIRED")

    def test_expired_challenge_denied(self):
        issue=self.sign_issue(start=self.now-timedelta(minutes=10),
                              end=self.now-timedelta(minutes=5))
        notes=self.sign_responses(issued=issue)
        self.assertEqual(self.check(issued=issue,responses=notes,
            pin=self.pin_of(issue,notes))[1],
                         "ISSUANCE_EXPIRED_OR_INVALID")

    def test_future_issuance_denied(self):
        issue=self.sign_issue(start=self.now+timedelta(minutes=1),
                              end=self.now+timedelta(minutes=3))
        notes=self.sign_responses(issued=issue)
        self.assertFalse(self.check(issued=issue,responses=notes,
            pin=self.pin_of(issue,notes))[0])

    def test_oversized_issuance_window_denied(self):
        issue=self.sign_issue(start=self.now-timedelta(seconds=1),
                              end=self.now+timedelta(minutes=8))
        notes=self.sign_responses(issued=issue)
        self.assertFalse(self.check(issued=issue,responses=notes,
            pin=self.pin_of(issue,notes))[0])

    def test_response_before_issuance_denied(self):
        notes=self.sign_responses(observed=self.now-timedelta(minutes=1))
        self.assertEqual(self.check(responses=notes,
            pin=self.pin_of(self.issued,notes))[1],
                         "TIMED_RESPONSE_BINDING_OR_WINDOW_INVALID")

    def test_response_after_expiry_denied(self):
        notes=self.sign_responses(observed=self.now+timedelta(minutes=3))
        self.assertFalse(self.check(responses=notes,
            pin=self.pin_of(self.issued,notes))[0])

    def test_repeated_timed_response_denied(self):
        notes=[self.responses[0],self.responses[0]]
        self.assertEqual(self.check(responses=notes,
            pin=self.pin_of(self.issued,notes))[1],
                         "DUPLICATE_OR_UNKNOWN_TIMED_RECIPIENT")

    def test_missing_second_response_denied(self):
        notes=self.responses[:1]
        self.assertFalse(self.check(responses=notes,
            pin=self.pin_of(self.issued,notes))[0])

    def test_forged_recipient_signature_denied(self):
        notes=json.loads(json.dumps(self.responses))
        notes[0]["signature"]=notes[1]["signature"]
        self.assertFalse(self.check(responses=notes,
            pin=self.pin_of(self.issued,notes))[0])

    def test_wrong_issuance_digest_denied(self):
        notes=json.loads(json.dumps(self.responses))
        notes[0]["payload"]["issuance_sha256"]="f"*64
        self.assertFalse(self.check(responses=notes,
            pin=self.pin_of(self.issued,notes))[0])

    def test_unpinned_response_reordering_denied(self):
        notes=list(reversed(self.responses))
        self.assertEqual(self.check(responses=notes)[1],
                         "INDEPENDENT_V85_EVIDENCE_PIN_MISMATCH")

    def test_missing_challenge_registration_denied(self):
        self.assertFalse(self.check(challenge_seq=0)[0])

    def test_stale_retention_registry_denied(self):
        self.assertEqual(self.check(retention_head="f"*64)[1],
                         "RETENTION_HISTORY_NOT_VERIFIED")

    def test_tampered_challenge_nonce_denied(self):
        issue=self.sign_issue(nonce="a"*64)
        notes=self.sign_responses(issued=issue)
        self.assertEqual(self.check(issued=issue,responses=notes,
            pin=self.pin_of(issue,notes))[1],
                         "ISSUANCE_BINDING_MISMATCH")

    def test_boolean_clock_not_allowed(self):
        self.assertFalse(self.check(now=True)[0])

    def test_no_production_permissions(self):
        self.assertFalse(execution_permitted())
