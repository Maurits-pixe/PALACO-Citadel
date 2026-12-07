import base64
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import visitcard_v100_conflict_archive as m
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.keys = {n: Ed25519PrivateKey.generate() for n in ("archive-a", "archive-b")}
        self.public = {n: k.public_key().public_bytes_raw() for n,k in self.keys.items()}
        self.params = {"historical_conflict_ledger": [],
            "receipt_authorities": {},
            "independently_pinned_receipt_sha256": "a"*64,
            "v98_parameters": {"independent_gossip_witnesses": {},
                "witnessed_histories": {},
                "v97_parameters": {"publication_witness_keys": {},
                    "v96_parameters": {"custodian_public_keys": {}}}}}
        payload = {"version":1,"scope":m.SCOPE,"go13":"HOLD",
            "previous_checkpoint_sha256":"0"*64,
            "ledger_sha256":m._digest([]),"evidence_sha256":m._digest([]),
            "receipt_history_sha256":"a"*64,
            "archive_roster_sha256":m._digest({n:k.hex() for n,k in self.public.items()}),
            "count":0}
        self.args = dict(v99_parameters=self.params, alternate_observations=[],
            archive_keys=self.public, previous_checkpoint_sha256="0"*64,
            pinned_checkpoint_sha256=m._digest(payload),
            attestations={n:base64.urlsafe_b64encode(k.sign(m.DOMAIN+n.encode()+b"\x00"+m._canonical(payload))).rstrip(b"=").decode()
                          for n,k in self.keys.items()})
    def verify(self):
        with patch.object(m,"verify_gossip_receipt_registry",return_value=(True,"OK")):
            return m.verify_conflict_archive(**self.args)[0]
    def test_valid_checkpoint(self):
        self.assertTrue(self.verify())
    def test_execution_denied(self):
        self.assertFalse(m.execution_permitted())
    def test_bad_checkpoint(self):
        self.args["pinned_checkpoint_sha256"]="f"*64
        self.assertFalse(self.verify())
    def test_duplicate_keys(self):
        self.public["archive-b"]=self.public["archive-a"]
        self.assertFalse(self.verify())
    def test_missing_signature(self):
        self.args["attestations"].pop("archive-b")
        self.assertFalse(self.verify())
    def test_wrong_predecessor(self):
        self.args["previous_checkpoint_sha256"]="1"*64
        self.assertFalse(self.verify())
    def test_unmatched_evidence(self):
        self.args["alternate_observations"]=[{}]
        self.assertFalse(self.verify())
    def test_upstream_failure(self):
        with patch.object(m,"verify_gossip_receipt_registry",return_value=(False,"INVALID")):
            self.assertFalse(m.verify_conflict_archive(**self.args)[0])

if __name__ == "__main__":
    unittest.main()
