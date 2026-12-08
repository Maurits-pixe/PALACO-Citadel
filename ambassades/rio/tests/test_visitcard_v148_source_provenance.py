import base64
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import visitcard_v147_source_provenance as src
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class SourceProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.private={n:Ed25519PrivateKey.generate() for n in ("source-a","source-b")}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        files={n:b"pass\n" for n in src.ROOTS}
        root=sorted(src.ROOTS)[0]
        files[root]=b"import visitcard_fixture_a\n"
        files["visitcard_fixture_a.py"]=b"from visitcard_fixture_b import value\n"
        files["visitcard_fixture_b.py"]=b"value=1\n"
        self.fields=dict(identity="a"*64,marker_pin="b"*64,release_pin="c"*64,
            commit_sha="d"*40,files=files)
        self.sign()

    def sign(self):
        p=src.subject(**self.fields)
        self.envelope={"payload":p,"signatures":{
            n:base64.urlsafe_b64encode(k.sign(src.DOMAIN+n.encode()+b"\x00"+
                _canonical(p))).rstrip(b"=").decode() for n,k in self.private.items()}}
        self.pin=_digest(self.envelope)

    def verify(self,**changes):
        args=dict(self.fields,expected_commit_sha="d"*40,attestation=self.envelope,
            pinned_attestation_sha256=self.pin,witness_keys=self.keys)
        args.update(changes)
        return src.verify_provenance(**args)

    def test_signed_transitive_graph(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_STATIC_SOURCE_PROVENANCE_INFORMATIONAL_HOLD"))
        graph=src.graph(self.fields["files"])
        self.assertEqual(graph["visitcard_fixture_a.py"]["local_imports"],["visitcard_fixture_b.py"])

    def test_transitive_mutation(self):
        files=dict(self.fields["files"])
        files["visitcard_fixture_b.py"]=b"value=2\n"
        self.assertFalse(self.verify(files=files)[0])

    def test_missing_transitive_dependency(self):
        files=dict(self.fields["files"])
        del files["visitcard_fixture_b.py"]
        self.assertFalse(self.verify(files=files)[0])

    def test_unreachable_file(self):
        files=dict(self.fields["files"],visitcard_orphan=b"pass")
        files["visitcard_orphan.py"]=files.pop("visitcard_orphan")
        self.assertFalse(self.verify(files=files)[0])

    def test_cycle_is_bounded(self):
        self.fields["files"]["visitcard_fixture_b.py"]=b"import visitcard_fixture_a\nvalue=1\n"
        self.sign()
        self.assertTrue(self.verify()[0])

    def test_relative_import_rejected(self):
        files=dict(self.fields["files"])
        files["visitcard_fixture_b.py"]=b"from . import value\n"
        self.assertFalse(self.verify(files=files)[0])

    def test_external_imports_recorded(self):
        self.fields["files"]["visitcard_fixture_b.py"]=b"import hashlib\nvalue=1\n"
        self.sign()
        self.assertTrue(self.verify()[0])
        self.assertEqual(src.graph(self.fields["files"])["visitcard_fixture_b.py"]["external_imports"],["hashlib"])

    def test_commit_pin_mismatch(self):
        self.assertEqual(self.verify(expected_commit_sha="e"*40),(False,"SOURCE_COMMIT_PIN_MISMATCH"))

    def test_marker_identity_release_binding(self):
        for field in ("identity","marker_pin","release_pin"):
            with self.subTest(field=field):
                self.assertFalse(self.verify(**{field:"e"*64})[0])

    def test_forged_signature(self):
        self.envelope["signatures"]["source-a"]=self.envelope["signatures"]["source-b"]
        self.assertFalse(self.verify(pinned_attestation_sha256=_digest(self.envelope))[0])

    def test_duplicate_witness_keys(self):
        self.keys["source-b"]=self.keys["source-a"]
        self.assertFalse(self.verify()[0])

    def test_exact_aggregate_budget(self):
        size=sum(map(len,self.fields["files"].values()))
        with patch.object(src,"MAX_TOTAL_BYTES",size):
            self.assertTrue(self.verify()[0])
        with patch.object(src,"MAX_TOTAL_BYTES",size-1):
            self.assertFalse(self.verify()[0])

    def test_ast_budget(self):
        with patch.object(src,"MAX_AST_NODES",1):
            self.assertFalse(self.verify()[0])

    def test_syntax_error(self):
        files=dict(self.fields["files"])
        files["visitcard_fixture_b.py"]=b"def :\n"
        self.assertFalse(self.verify(files=files)[0])

    def test_execution_denied(self):
        self.assertFalse(src.execution_permitted())
