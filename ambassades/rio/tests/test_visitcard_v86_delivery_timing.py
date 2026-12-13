"""RIO v8.6 independently witnessed send/receive ordering regressions."""
import base64
import json
from datetime import timedelta
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from test_visitcard_v85_timed_issuance import V85TimedIssuanceTests
from visitcard_v74_trusted_time import _digest
from visitcard_v86_delivery_timing import (
    DOMAIN, SCOPE, verify_independent_delivery_timing, execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class V86DeliveryTimingTests(unittest.TestCase):
    def setUp(self):
        self.f = V85TimedIssuanceTests(
            "test_independent_issuer_and_dual_timed_responses")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.witness_id = "independent-transport-observer"
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)
        self.delivery_id = "delivery-001"
        self.dispatch = self.sign(
            "DISPATCH", None, None, self.f.now - timedelta(seconds=5))
        self.receipts = [
            self.sign("RECEIVED", item["payload"]["signer_id"],
                      _digest(item), self.f.now - timedelta(seconds=1))
            for item in self.f.responses
        ]
        self.pin = self.pin_of(self.dispatch, self.receipts)

    def v85(self):
        f = self.f
        return dict(
            v82_parameters=f.v.params(),
            retention_db=f.v.v.db,
            pinned_retention_sequence=f.v.v.seq,
            pinned_retention_head_sha256=f.v.v.head,
            challenge_db=f.v.db,
            pinned_challenge_sequence=f.v.seq,
            pinned_challenge_head_sha256=f.v.head,
            challenge_evidence=f.v.evidence,
            issued_challenge=f.issued,
            issuer_id=f.issuer_id,
            issuer_public_key=f.issuer_public,
            timed_responses=f.responses,
            trusted_now=f.now,
            independently_pinned_v85_sha256=f.pin,
        )

    def sign(self, phase, recipient, response_sha, at):
        p = {
            "version": 1, "scope": SCOPE, "signer_id": self.witness_id,
            "delivery_id": self.delivery_id, "phase": phase,
            "challenge_nonce": self.f.v.evidence["challenge"]["nonce"],
            "issuance_sha256": _digest(self.f.issued),
            "response_sha256": response_sha, "recipient_id": recipient,
            "observed_at": at.isoformat(), "go13": "HOLD",
        }
        return {"payload":p, "signature": encoded(self.key.sign(
            DOMAIN + self.witness_id.encode() + b"\x00" + _canonical(p)))}

    def pin_of(self, dispatch, receipts):
        return _digest({"dispatch_evidence": dispatch,
                        "response_delivery_evidence": receipts,
                        "go13": "HOLD"})

    def check(self, **kw):
        return verify_independent_delivery_timing(
            v85_parameters=kw.get("v85", self.v85()),
            transport_witness_id=self.witness_id,
            transport_witness_public_key=kw.get("public", self.public),
            dispatch_evidence=kw.get("dispatch", self.dispatch),
            response_delivery_evidence=kw.get("receipts", self.receipts),
            independently_pinned_delivery_sha256=kw.get("pin", self.pin))

    def test_independently_signed_delivery_and_receipt(self):
        self.assertEqual(self.check(), (
            True, "VERIFIED_DELIVERY_INFORMATIONAL_GO13_HOLD"))

    def test_witness_reusing_issuer_key_is_denied(self):
        self.assertEqual(self.check(public=self.f.issuer_public)[1],
                         "TRANSPORT_WITNESS_NOT_INDEPENDENT")

    def test_witness_reusing_recipient_key_is_denied(self):
        key = self.f.v.v.v.f.rec_keys["independent-recipient-a"]
        self.assertEqual(self.check(public=key)[1],
                         "TRANSPORT_WITNESS_NOT_INDEPENDENT")

    def test_forged_dispatch_signature_denied(self):
        altered = json.loads(json.dumps(self.dispatch))
        altered["signature"] = self.receipts[0]["signature"]
        self.assertFalse(self.check(
            dispatch=altered, pin=self.pin_of(altered, self.receipts))[0])

    def test_wrong_issuance_binding_denied(self):
        altered = json.loads(json.dumps(self.dispatch))
        altered["payload"]["issuance_sha256"] = "f"*64
        self.assertFalse(self.check(
            dispatch=altered, pin=self.pin_of(altered, self.receipts))[0])

    def test_dispatch_before_issuance_denied(self):
        altered = self.sign("DISPATCH", None, None,
            self.f.now - timedelta(minutes=1))
        self.assertEqual(self.check(
            dispatch=altered, pin=self.pin_of(altered,self.receipts))[1],
            "DISPATCH_OUTSIDE_WINDOW")

    def test_dispatch_after_expiration_denied(self):
        altered = self.sign("DISPATCH", None, None,
            self.f.now + timedelta(minutes=3))
        self.assertFalse(self.check(
            dispatch=altered, pin=self.pin_of(altered,self.receipts))[0])

    def test_receive_before_dispatch_denied(self):
        altered = [
            self.sign("RECEIVED", item["payload"]["signer_id"], _digest(item),
                      self.f.now - timedelta(seconds=6))
            for item in self.f.responses]
        self.assertFalse(self.check(
            receipts=altered, pin=self.pin_of(self.dispatch,altered))[0])

    def test_receive_after_expiration_denied(self):
        altered = [
            self.sign("RECEIVED", item["payload"]["signer_id"], _digest(item),
                      self.f.now + timedelta(minutes=3))
            for item in self.f.responses]
        self.assertFalse(self.check(
            receipts=altered, pin=self.pin_of(self.dispatch,altered))[0])

    def test_duplicate_delivery_recipient_denied(self):
        altered = [self.receipts[0],self.receipts[0]]
        self.assertEqual(self.check(
            receipts=altered,pin=self.pin_of(self.dispatch,altered))[1],
            "DUPLICATE_OR_UNKNOWN_DELIVERY_RECIPIENT")

    def test_missing_second_receipt_denied(self):
        altered = self.receipts[:1]
        self.assertFalse(self.check(
            receipts=altered,pin=self.pin_of(self.dispatch,altered))[0])

    def test_wrong_response_digest_denied(self):
        altered = [
            self.sign("RECEIVED", item["payload"]["signer_id"], "f"*64,
                      self.f.now - timedelta(seconds=1))
            for item in self.f.responses]
        self.assertEqual(self.check(
            receipts=altered,pin=self.pin_of(self.dispatch,altered))[1],
            "RECEPTION_ORDER_OR_BINDING_INVALID")

    def test_different_delivery_id_denied(self):
        self.delivery_id = "delivery-other"
        altered = self.sign("RECEIVED",
             self.f.responses[0]["payload"]["signer_id"],
             _digest(self.f.responses[0]),
             self.f.now - timedelta(seconds=1))
        notes = [altered, self.receipts[1]]
        self.assertFalse(self.check(
            receipts=notes, pin=self.pin_of(self.dispatch,notes))[0])

    def test_unpinned_evidence_reordering_denied(self):
        notes=list(reversed(self.receipts))
        self.assertEqual(self.check(receipts=notes)[1],
                         "INDEPENDENT_DELIVERY_PIN_MISMATCH")

    def test_v85_invalid_evidence_denied(self):
        params=self.v85()
        params["issuer_public_key"]=b"0"*32
        self.assertFalse(self.check(v85=params)[0])

    def test_dispatch_recipient_must_be_null(self):
        altered=self.sign("DISPATCH","independent-recipient-a",
                          None,self.f.now-timedelta(seconds=5))
        self.assertFalse(self.check(
            dispatch=altered,pin=self.pin_of(altered,self.receipts))[0])

    def test_boolean_clock_not_accepted(self):
        params=self.v85()
        params["trusted_now"]=True
        self.assertFalse(self.check(v85=params)[0])

    def test_no_production_permissions(self):
        self.assertFalse(execution_permitted())
