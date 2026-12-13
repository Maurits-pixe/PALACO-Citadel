import base64
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import visitcard_v142_runtime_attestation as rt
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class RuntimeAttestationTests(unittest.TestCase):
    def setUp(self):
        self.private={n:Ed25519PrivateKey.generate() for n in ("runtime-a","runtime-b")}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        self.fields=dict(identity="a"*64,marker_pin="b"*64,
            runtime_version=[14,2,0],release_sha256="c"*64,
            files={n:("source:"+n).encode() for n in rt.REQUIRED})
        self.sign()

    def sign(self):
        p=rt.subject(**self.fields)
        self.envelope={"payload":p,"signatures":{
            n:base64.urlsafe_b64encode(k.sign(rt.DOMAIN+n.encode()+b"\x00"+
                _canonical(p))).rstrip(b"=").decode() for n,k in self.private.items()}}
        self.pin=_digest(self.envelope)

    def verify(self,**changes):
        args=dict(self.fields,minimum_version=[14,1,0],
            expected_release_sha256="c"*64,attestation=self.envelope,
            pinned_attestation_sha256=self.pin,witness_keys=self.keys)
        args.update(changes)
        return rt.verify_runtime(**args)

    def test_authentic_snapshot(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_RUNTIME_SNAPSHOT_INFORMATIONAL_HOLD"))

    def test_mutated_each_file(self):
        for name in rt.REQUIRED:
            with self.subTest(name=name):
                files=dict(self.fields["files"])
                files[name]+=b"!"
                self.assertFalse(self.verify(files=files)[0])

    def test_missing_and_extra_files(self):
        files=dict(self.fields["files"])
        del files[rt.REQUIRED[0]]
        self.assertFalse(self.verify(files=files)[0])
        files=dict(self.fields["files"],unexpected=b"x")
        self.assertFalse(self.verify(files=files)[0])

    def test_old_signed_version_against_new_floor(self):
        self.assertEqual(self.verify(minimum_version=[14,3,0]),
            (False,"RUNTIME_VERSION_ROLLBACK"))

    def test_floor_below_compiled_minimum(self):
        self.assertEqual(self.verify(minimum_version=[14,0,9]),
            (False,"RUNTIME_VERSION_ROLLBACK"))

    def test_boolean_version_denied(self):
        self.assertFalse(self.verify(runtime_version=[14,2,True])[0])

    def test_wrong_release_pin(self):
        self.assertEqual(self.verify(expected_release_sha256="d"*64),
            (False,"RUNTIME_RELEASE_PIN_MISMATCH"))

    def test_wrong_identity_and_marker(self):
        self.assertFalse(self.verify(identity="d"*64)[0])
        self.assertFalse(self.verify(marker_pin="d"*64)[0])

    def test_forged_signature_with_recomputed_pin(self):
        self.envelope["signatures"]["runtime-a"]=self.envelope["signatures"]["runtime-b"]
        self.assertFalse(self.verify(pinned_attestation_sha256=_digest(self.envelope))[0])

    def test_duplicate_witness_keys(self):
        self.keys["runtime-b"]=self.keys["runtime-a"]
        self.assertFalse(self.verify()[0])

    def test_wrong_attestation_pin(self):
        self.assertFalse(self.verify(pinned_attestation_sha256="d"*64)[0])

    def test_exact_file_budget(self):
        files={n:b"x"*rt.MAX_FILE_BYTES for n in rt.REQUIRED}
        self.fields["files"]=files
        self.sign()
        self.assertTrue(self.verify()[0])
        oversized=dict(files)
        oversized[rt.REQUIRED[0]]+=b"x"
        self.assertFalse(self.verify(files=oversized)[0])

    def test_empty_and_mutable_file_rejected(self):
        for value in (b"",bytearray(b"x")):
            files=dict(self.fields["files"])
            files[rt.REQUIRED[0]]=value
            self.assertFalse(self.verify(files=files)[0])

    def test_execution_denied(self):
        self.assertFalse(rt.execution_permitted())
