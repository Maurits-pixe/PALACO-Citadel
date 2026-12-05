"""RIO v7.5 independently witnessed clock freshness negative regressions."""
from datetime import timedelta
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_visitcard_v74_trusted_time import V74TrustedTimeTests, digest, NOW
from visitcard_v74_trusted_time import TSA_DOMAIN, TSA_SCOPE
from visitcard_v75_freshness import (
    FRESHNESS_DOMAIN, FRESHNESS_SCOPE, verify_fresh_dual_source,
    execution_permitted,
)


class V75FreshnessTests(unittest.TestCase):
    def setUp(self):
        self.v = V74TrustedTimeTests("test_independent_timestamp_and_revocation_evidence")
        self.v.setUp()
        self.addCleanup(self.v.doCleanups)
        self.tsa2 = Ed25519PrivateKey.generate()
        self.tsa2_id = "independent-tsa-two"
        self.tsa2_pub = self.tsa2.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw)
        self.second = []
        for record in self.v.certificates:
            p = dict(record["payload"])
            p["signer_id"] = self.tsa2_id
            from visitcard_v72_notary import _time
            p["gen_time"] = (_time(p["gen_time"]) - timedelta(seconds=10)).isoformat()
            self.second.append(self.v.sign(p,self.tsa2,TSA_DOMAIN,self.tsa2_id))
        self.witness_priv = {
            "external-witness-a":Ed25519PrivateKey.generate(),
            "external-witness-b":Ed25519PrivateKey.generate()}
        self.witness_keys = {identity:private.public_key().public_bytes(
            Encoding.Raw,PublicFormat.Raw)
            for identity,private in self.witness_priv.items()}
        from visitcard_v72_notary import _time
        self.snapshot_at = _time(self.v.snapshot["payload"]["snapshot_at"])
        self.now = self.snapshot_at + timedelta(seconds=90)
        self.attestations = self.attest()
        self.pin = self.current_pin()

    def subject(self):
        return digest({"primary_certificates":self.v.certificates,
                       "secondary_certificates":self.second,
                       "revocation_snapshot":self.v.snapshot,
                       "succession_sequence":self.v.v.seq,
                       "succession_head_sha256":self.v.v.head,
                       "notary_sequence":self.v.v.f.seq,
                       "notary_head_sha256":self.v.v.f.head})

    def attest(self, time=None):
        ts = self.snapshot_at+timedelta(seconds=30) if time is None else time
        return [self.v.sign({
            "version":1,"scope":FRESHNESS_SCOPE,"signer_id":name,
            "subject_sha256":self.subject(),"witnessed_at":ts.isoformat()
        }, key,FRESHNESS_DOMAIN,name)
          for name,key in self.witness_priv.items()]

    def current_pin(self):
        return digest({"primary_certificates":self.v.certificates,
                       "secondary_certificates":self.second,
                       "revocation_snapshot":self.v.snapshot,
                       "freshness_attestations":self.attestations,
                       "succession_sequence":self.v.v.seq,
                       "succession_head_sha256":self.v.v.head,
                       "notary_sequence":self.v.v.f.seq,
                       "notary_head_sha256":self.v.v.f.head})

    def check(self, **kw):
        return verify_fresh_dual_source(
            self.v.v.f.db,
            initial_keys=self.v.v.f.roots, initial_ids=self.v.v.f.ids,
            governor_keys=self.v.v.gkeys, governor_ids=self.v.v.gids,
            succession_sequence=self.v.v.seq,
            succession_head_sha256=self.v.v.head,
            notary_sequence=self.v.v.f.seq,
            notary_head_sha256=self.v.v.f.head,
            primary_tsa_id=self.v.tsa_id,
            primary_tsa_public_key=self.v.tsa_pub,
            secondary_tsa_id=self.tsa2_id,
            secondary_tsa_public_key=kw.get("secondary_key",self.tsa2_pub),
            revocation_id=self.v.rev_id,
            revocation_public_key=self.v.rev_pub,
            primary_certificates=self.v.certificates,
            secondary_certificates=kw.get("second",self.second),
            revocation_snapshot=self.v.snapshot,
            witnesses=kw.get("witnesses",self.witness_keys),
            freshness_attestations=kw.get("attestations",self.attestations),
            trusted_now=kw.get("now",self.now),
            independently_pinned_v74_sha256=self.v.pin,
            independently_pinned_v75_sha256=kw.get("pin",self.pin))

    def test_complete_dual_source_attestation(self):
        self.assertEqual(self.check(),(True,"VERIFIED_INFORMATIONAL_GO13_HOLD"))

    def test_stale_revocation_snapshot_rejected(self):
        self.assertEqual(self.check(now=self.now+timedelta(hours=1))[0],False)

    def test_future_clock_outside_skew_rejected(self):
        self.assertFalse(self.check(now=self.snapshot_at-timedelta(minutes=2))[0])

    def test_missing_secondary_timestamp_rejected(self):
        self.assertFalse(self.check(second=self.second[:-1],
            pin=self.current_pin())[0])

    def test_secondary_signature_forgery_rejected(self):
        bad=json.loads(json.dumps(self.second))
        bad[0]["signature"]=bad[-1]["signature"]
        self.assertFalse(self.check(second=bad)[0])

    def test_secondary_tsa_key_reuse_rejected(self):
        self.assertFalse(self.check(secondary_key=self.v.tsa_pub)[0])

    def test_second_tsa_later_than_primary_rejected_even_with_new_pin(self):
        bad=json.loads(json.dumps(self.second))
        bad[0]["payload"]["gen_time"]=self.v.certificates[0]["payload"]["gen_time"]
        from visitcard_v72_notary import _time
        p=bad[0]["payload"]
        p["gen_time"]=(_time(p["gen_time"])+timedelta(seconds=1)).isoformat()
        bad[0]=self.v.sign(p,self.tsa2,TSA_DOMAIN,self.tsa2_id)
        self.assertFalse(self.check(second=bad)[0])

    def test_missing_witness_rejected(self):
        self.assertFalse(self.check(attestations=self.attestations[:1])[0])

    def test_duplicate_witness_rejected(self):
        self.assertFalse(self.check(attestations=[self.attestations[0]]*2)[0])

    def test_witness_key_reuse_rejected(self):
        bad=dict(self.witness_keys)
        bad["external-witness-b"]=bad["external-witness-a"]
        self.assertFalse(self.check(witnesses=bad)[0])

    def test_untrusted_witness_signature_rejected(self):
        bad=json.loads(json.dumps(self.attestations))
        bad[0]["signature"]=bad[1]["signature"]
        self.assertFalse(self.check(attestations=bad)[0])

    def test_independent_pin_detects_swapped_certificate(self):
        self.assertEqual(self.check(second=list(reversed(self.second)))[1],
                         "V75_EVIDENCE_PIN_MISMATCH")

    def test_stale_witness_rejected(self):
        notes=self.attest(self.snapshot_at-timedelta(minutes=10))
        self.assertFalse(self.check(attestations=notes)[0])

    def test_unbound_witness_subject_rejected(self):
        bad=json.loads(json.dumps(self.attestations))
        p=dict(bad[0]["payload"])
        p["subject_sha256"]="f"*64
        bad[0]=self.v.sign(p,self.witness_priv[p["signer_id"]],
                           FRESHNESS_DOMAIN,p["signer_id"])
        self.assertFalse(self.check(attestations=bad)[0])

    def test_revoked_secondary_tsa_at_certification_rejected(self):
        from test_visitcard_v74_trusted_time import b64
        item = {"public_key":b64(self.tsa2_pub),
                "revoked_at":(NOW-timedelta(days=1)).isoformat()}
        snapshot = self.v.revoke([item])
        self.assertNotEqual(snapshot, self.v.snapshot)
        # Re-pin the complete signed evidence, including updated witness subjects.
        self.v.snapshot = snapshot
        self.v.pin = self.v.current_pin()
        self.attestations = self.attest()
        self.pin = self.current_pin()
        self.assertFalse(self.check()[0])

    def test_revoked_freshness_witness_rejected(self):
        from test_visitcard_v74_trusted_time import b64
        key = self.witness_keys["external-witness-a"]
        item = {"public_key":b64(key),
                "revoked_at":(NOW-timedelta(days=1)).isoformat()}
        self.v.snapshot = self.v.revoke([item])
        self.v.pin = self.v.current_pin()
        self.attestations = self.attest()
        self.pin = self.current_pin()
        self.assertFalse(self.check()[0])

    def test_no_production_permissions(self):
        self.assertFalse(execution_permitted())
