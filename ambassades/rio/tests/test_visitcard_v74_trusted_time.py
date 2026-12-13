"""v7.4 malicious timestamp, revocation and pin regression tests."""
import base64
from datetime import timedelta
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_visitcard_v73_auditor_succession import V73AuditorSuccessionTests, NOW
from visitcard_v74_trusted_time import (
    TSA_DOMAIN, REVOCATION_DOMAIN, TSA_SCOPE, REVOCATION_SCOPE,
    verify_trusted_time_and_revocation, execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def digest(obj):
    return hashlib.sha256(_canonical(obj)).hexdigest()


class V74TrustedTimeTests(unittest.TestCase):
    def setUp(self):
        self.v = V73AuditorSuccessionTests("test_original_notary_signatures_stay_valid_after_rotation")
        self.v.setUp()
        self.addCleanup(self.v.doCleanups)
        self.v.f.saved()
        self.v.saved()
        self.tsa = Ed25519PrivateKey.generate()
        self.rev = Ed25519PrivateKey.generate()
        self.tsa_id = "independent-tsa"
        self.rev_id = "independent-revocation"
        self.tsa_pub = self.tsa.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.rev_pub = self.rev.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self.certificates = []
        for kind, table, at in (
            ("succession", "rio_v73_succession", self.v.effective),
            ("notary", "rio_v72_notary", NOW),
        ):
            rows = self.v.f.db.execute(
                f"SELECT evidence_json FROM {table} ORDER BY sequence").fetchall()
            for sequence, (raw,) in enumerate(rows, 1):
                payload = {"version":1,"scope":TSA_SCOPE,"signer_id":self.tsa_id,
                    "kind":kind,"sequence":sequence,
                    "evidence_sha256":digest(json.loads(raw)),
                    "gen_time":(at-timedelta(minutes=1)).isoformat()}
                self.certificates.append(self.sign(payload, self.tsa, TSA_DOMAIN, self.tsa_id))
        self.snapshot = self.revoke([])
        self.pin = self.current_pin()

    def sign(self, payload, signer, domain, name):
        return {"payload":payload, "signature":b64(
            signer.sign(domain+name.encode()+b"\x00"+_canonical(payload)))}

    def revoke(self, items):
        payload = {"version":1,"scope":REVOCATION_SCOPE,
                   "signer_id":self.rev_id,
                   "snapshot_at":(self.v.effective+timedelta(days=1)).isoformat(),
                   "revoked":items}
        return self.sign(payload, self.rev, REVOCATION_DOMAIN, self.rev_id)

    def current_pin(self):
        return digest({"certificates":self.certificates,
                       "revocation_snapshot":self.snapshot})

    def check(self, **kw):
        return verify_trusted_time_and_revocation(
            self.v.f.db,
            initial_keys=self.v.f.roots, initial_ids=self.v.f.ids,
            governor_keys=self.v.gkeys, governor_ids=self.v.gids,
            succession_sequence=self.v.seq,
            succession_head_sha256=self.v.head,
            notary_sequence=self.v.f.seq,
            notary_head_sha256=self.v.f.head,
            tsa_id=self.tsa_id,
            tsa_public_key=kw.get("tsa_key",self.tsa_pub),
            revocation_id=self.rev_id,
            revocation_public_key=self.rev_pub,
            certificates=kw.get("certs",self.certificates),
            revocation_snapshot=kw.get("snapshot",self.snapshot),
            independently_pinned_evidence_sha256=kw.get("pin",self.pin))

    def test_independent_timestamp_and_revocation_evidence(self):
        self.assertEqual(self.check(), (True,"VERIFIED_INFORMATIONAL_GO13_HOLD"))

    def test_backdated_claim_rejected_even_with_valid_tsa_signature(self):
        certs=json.loads(json.dumps(self.certificates))
        payload=dict(certs[0]["payload"])
        payload["gen_time"]=(self.v.effective+timedelta(seconds=1)).isoformat()
        certs[0]=self.sign(payload,self.tsa,TSA_DOMAIN,self.tsa_id)
        self.assertFalse(self.check(certs=certs,pin=digest({
            "certificates":certs,"revocation_snapshot":self.snapshot}))[0])

    def test_tampered_signature_rejected_even_if_new_pin_is_supplied(self):
        certs=json.loads(json.dumps(self.certificates))
        certs[0]["signature"]=certs[1]["signature"]
        self.assertFalse(self.check(certs=certs,pin=digest({
            "certificates":certs,"revocation_snapshot":self.snapshot}))[0])

    def test_revoked_tsa_at_certification_rejected(self):
        item={"public_key":b64(self.tsa_pub),
              "revoked_at":(NOW-timedelta(days=1)).isoformat()}
        snapshot=self.revoke([item])
        self.assertFalse(self.check(snapshot=snapshot,pin=digest({
            "certificates":self.certificates,"revocation_snapshot":snapshot}))[0])

    def test_revoked_historical_auditor_at_certification_rejected(self):
        oldkey=self.v.f.roots[self.v.f.ids[0]]
        item={"public_key":b64(oldkey),
              "revoked_at":(NOW-timedelta(days=1)).isoformat()}
        snapshot=self.revoke([item])
        self.assertFalse(self.check(snapshot=snapshot,pin=digest({
            "certificates":self.certificates,"revocation_snapshot":snapshot}))[0])

    def test_missing_certificate_rejected(self):
        certs=self.certificates[:-1]
        self.assertFalse(self.check(certs=certs,pin=digest({
            "certificates":certs,"revocation_snapshot":self.snapshot}))[0])

    def test_old_independent_pin_detects_evidence_replacement(self):
        certs=list(reversed(self.certificates))
        self.assertEqual(self.check(certs=certs)[1],"EVIDENCE_PIN_MISMATCH")

    def test_duplicate_certificate_rejected(self):
        certs=[self.certificates[0],self.certificates[0]]
        self.assertFalse(self.check(certs=certs,pin=digest({
            "certificates":certs,"revocation_snapshot":self.snapshot}))[0])

    def test_untrusted_tsa_root_rejected(self):
        other=Ed25519PrivateKey.generate().public_key().public_bytes(
            Encoding.Raw,PublicFormat.Raw)
        self.assertFalse(self.check(tsa_key=other)[0])

    def test_execution_never_permitted(self):
        self.assertFalse(execution_permitted())
