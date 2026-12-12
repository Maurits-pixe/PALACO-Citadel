import base64
import copy
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import visitcard_v122_generation_receipt as receipt
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class GenerationReceiptTests(unittest.TestCase):
    def setUp(self):
        self.private={n:Ed25519PrivateKey.generate() for n in ("a","b")}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        self.fields=dict(registry_identity="a"*64,ledger_sha256="b"*64,
            checkpoint_history_sha256="c"*64,roster_history_sha256="d"*64,
            generation=1,challenge="e"*64)
        self.expected=receipt.subject(**self.fields)
        self.envelope={"payload":copy.deepcopy(self.expected),"signatures":{
            n:base64.urlsafe_b64encode(k.sign(receipt.DOMAIN+n.encode()+b"\x00"+
                _canonical(self.expected))).rstrip(b"=").decode()
            for n,k in self.private.items()}}

    def verify(self,**changes):
        args=dict(receipt=self.envelope,expected_subject=self.expected,
            expected_subject_sha256=_digest(self.expected),witness_keys=self.keys)
        args.update(changes)
        return receipt.verify_generation_receipt(**args)

    def test_authentic_receipt(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_GENERATION_RECEIPT_INFORMATIONAL_HOLD"))

    def test_every_subject_binding(self):
        for field in self.fields:
            with self.subTest(field=field):
                fields=dict(self.fields)
                fields[field]=2 if field=="generation" else "f"*64
                expected=receipt.subject(**fields)
                self.assertFalse(self.verify(expected_subject=expected,
                    expected_subject_sha256=_digest(expected))[0])

    def test_wrong_external_pin(self):
        self.assertFalse(self.verify(expected_subject_sha256="f"*64)[0])

    def test_missing_signature(self):
        del self.envelope["signatures"]["a"]
        self.assertFalse(self.verify()[0])

    def test_forged_signature(self):
        self.envelope["signatures"]["a"]=self.envelope["signatures"]["b"]
        self.assertFalse(self.verify()[0])

    def test_duplicate_keys(self):
        self.keys["b"]=self.keys["a"]
        self.assertFalse(self.verify()[0])

    def test_boolean_generation(self):
        with self.assertRaises(ValueError):
            receipt.subject(**dict(self.fields,generation=True))

    def test_payload_authority_mutation(self):
        self.envelope["payload"]["go13"]="ALLOW"
        self.assertFalse(self.verify()[0])

    def test_execution_denied(self):
        self.assertFalse(receipt.execution_permitted())
