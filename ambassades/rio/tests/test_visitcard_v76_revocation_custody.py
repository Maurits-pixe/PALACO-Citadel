"""RIO v7.6 high-water and dual-custody negative regression tests."""
import json
from datetime import timedelta
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_visitcard_v75_freshness import V75FreshnessTests, digest
from test_visitcard_v74_trusted_time import b64
from visitcard_v76_revocation_custody import (
    EVENT_DOMAIN, EVENT_SCOPE, CUSTODY_DOMAIN, CUSTODY_SCOPE, GENESIS,
    verify_revocation_custody, execution_permitted,
)


class V76RevocationCustodyTests(unittest.TestCase):
    def setUp(self):
        self.v=V75FreshnessTests("test_complete_dual_source_attestation")
        self.v.setUp()
        self.addCleanup(self.v.doCleanups)
        self.events=[]
        self.sequence=0
        self.head=GENESIS
        self.private={name:Ed25519PrivateKey.generate()
                      for name in ("custodian-one","custodian-two")}
        self.custodians={name:k.public_key().public_bytes(
            Encoding.Raw,PublicFormat.Raw) for name,k in self.private.items()}
        self.receipts=self.receipt_pair()
        self.pin=digest(self.receipts)

    def params(self):
        v=self.v
        return dict(
            db=v.v.v.f.db,
            initial_keys=v.v.v.f.roots, initial_ids=v.v.v.f.ids,
            governor_keys=v.v.v.gkeys, governor_ids=v.v.v.gids,
            succession_sequence=v.v.v.seq,
            succession_head_sha256=v.v.v.head,
            notary_sequence=v.v.v.f.seq,
            notary_head_sha256=v.v.v.f.head,
            primary_tsa_id=v.v.tsa_id,
            primary_tsa_public_key=v.v.tsa_pub,
            secondary_tsa_id=v.tsa2_id,
            secondary_tsa_public_key=v.tsa2_pub,
            revocation_id=v.v.rev_id,
            revocation_public_key=v.v.rev_pub,
            primary_certificates=v.v.certificates,
            secondary_certificates=v.second,
            revocation_snapshot=v.v.snapshot,
            witnesses=v.witness_keys,
            freshness_attestations=v.attestations,
            trusted_now=v.now,
            independently_pinned_v74_sha256=v.v.pin,
            independently_pinned_v75_sha256=v.pin,
        )

    def receipt_pair(self):
        subject=digest({"version":1,"sequence":self.sequence,
                        "head_sha256":self.head,
                        "snapshot_sha256":digest(self.v.v.snapshot),
                        "go13":"HOLD"})
        return [self.v.v.sign({
            "version":1,"scope":CUSTODY_SCOPE,"signer_id":name,
            "subject_sha256":subject,"sequence":self.sequence,
            "head_sha256":self.head,
            "observed_at":(self.v.snapshot_at+timedelta(seconds=30)).isoformat(),
        },key,CUSTODY_DOMAIN,name) for name,key in self.private.items()]

    def check(self, **kw):
        return verify_revocation_custody(
            v75_parameters=kw.get("parameters",self.params()),
            revocation_events=kw.get("events",self.events),
            revocation_authority_id=self.v.v.rev_id,
            revocation_authority_public_key=self.v.v.rev_pub,
            custody_receipts=kw.get("receipts",self.receipts),
            independent_custodians=kw.get("custodians",self.custodians),
            independently_pinned_sequence=kw.get("sequence",self.sequence),
            independently_pinned_head_sha256=kw.get("head",self.head),
            independently_pinned_custody_sha256=kw.get("pin",self.pin))

    def test_empty_genesis_matches_empty_signed_snapshot(self):
        self.assertEqual(self.check(),(True,"VERIFIED_INFORMATIONAL_GO13_HOLD"))

    def test_bad_external_highwater_blocks(self):
        self.assertEqual(self.check(head="f"*64)[1],"INDEPENDENT_HIGH_WATER_MISMATCH")

    def test_boolean_highwater_rejected(self):
        self.assertFalse(self.check(sequence=True)[0])

    def test_missing_custodian_blocks(self):
        self.assertFalse(self.check(receipts=self.receipts[:1])[0])

    def test_duplicate_custodian_blocks(self):
        receipts=[self.receipts[0],self.receipts[0]]
        self.assertFalse(self.check(receipts=receipts,pin=digest(receipts))[0])

    def test_reused_custody_key_blocks(self):
        roots=dict(self.custodians)
        roots["custodian-two"]=roots["custodian-one"]
        self.assertFalse(self.check(custodians=roots)[0])

    def test_wrong_custodian_signature_blocks(self):
        receipts=json.loads(json.dumps(self.receipts))
        receipts[0]["signature"]=receipts[1]["signature"]
        self.assertFalse(self.check(receipts=receipts,pin=digest(receipts))[0])

    def test_unpinned_receipt_reordering_blocks(self):
        self.assertEqual(self.check(receipts=list(reversed(self.receipts)))[1],
                         "CUSTODY_RECEIPTS_PIN_MISMATCH")

    def test_backdated_custodian_receipt_blocks(self):
        receipts=json.loads(json.dumps(self.receipts))
        p=dict(receipts[0]["payload"])
        p["observed_at"]=(self.v.snapshot_at-timedelta(seconds=1)).isoformat()
        receipts[0]=self.v.v.sign(p,self.private["custodian-one"],
                                   CUSTODY_DOMAIN,"custodian-one")
        self.assertFalse(self.check(receipts=receipts,pin=digest(receipts))[0])

    def test_forged_event_without_snapshot_change_blocks(self):
        private=self.v.v.rev
        payload={"version":1,"scope":EVENT_SCOPE,"signer_id":self.v.v.rev_id,
                 "sequence":1,"previous_sha256":GENESIS,
                 "public_key":b64(Ed25519PrivateKey.generate().public_key().public_bytes(
                     Encoding.Raw,PublicFormat.Raw)),
                 "revoked_at":(self.v.snapshot_at-timedelta(seconds=30)).isoformat()}
        event=self.v.v.sign(payload,private,EVENT_DOMAIN,self.v.v.rev_id)
        self.assertFalse(self.check(events=[event],sequence=1)[0])

    def test_no_execution_permissions(self):
        self.assertFalse(execution_permitted())
