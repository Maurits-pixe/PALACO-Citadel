"""Real RFC3161/CMS/CRL checks; v9.1 runtime publication gate isolated."""
import hashlib
import unittest
from datetime import datetime, timezone
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from test_visitcard_v95_real_rfc3161 import V95RealRfc3161IntegrationTests as Fixture
from test_visitcard_v93_historical_tsa import V93HistoricalTSATests
from visitcard_v94_authenticated_gentime import (
    verify_authenticated_rfc3161_gentime, _extract_and_verify)
from visitcard_v74_trusted_time import _digest

def sha(data):
    return hashlib.sha256(data).hexdigest()

class TimestampIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        Fixture.setUpClass()
    @classmethod
    def tearDownClass(cls):
        Fixture.tearDownClass()

    def setUp(self):
        f=Fixture
        self.h=V93HistoricalTSATests("test_signed_crl_and_historical_cert_chain")
        self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        h=self.h
        h.root=x509.load_pem_x509_certificate(f.root_pem)
        h.signer=x509.load_pem_x509_certificate(f.chain_pem)
        h.crl=x509.load_pem_x509_crl(f.crl_pem)
        ok,reason,h.gen=_extract_and_verify(executable=f.openssl,
            reply=f.response,expected_signer_sha256=f.signer_pin)
        self.assertTrue(ok,reason)
        h.now=datetime.now(timezone.utc)
        h.v92=dict(v91_parameters={},tsa_reply_der=f.response,
            original_request_der=f.request,exact_evidence_bytes=f.evidence,
            tsa_root_certificate_pem=f.root_pem,
            independently_pinned_tsa_root_sha256=sha(h.root.public_bytes(serialization.Encoding.DER)),
            tsa_intermediate_and_signer_pem=f.chain_pem,
            independently_pinned_chain_sha256=sha(f.chain_pem),
            validated_crls_pem=f.crl_pem,independently_pinned_crls_sha256=sha(f.crl_pem),
            independently_pinned_reply_sha256=sha(f.response),
            independently_pinned_request_sha256=sha(f.request),
            openssl_executable=f.openssl)
        h.receipts=h.sign_receipts()
        h.pin=_digest(h.receipts)
        self.args=dict(v93_parameters=h.params(),
            independently_pinned_extracted_gen_time=h.gen.isoformat(),
            openssl_executable=f.openssl)

    def verify(self,upstream=(True,"ISOLATED_V91")):
        with patch("visitcard_v92_rfc3161.verify_publication_log_checkpoint",return_value=upstream):
            return verify_authenticated_rfc3161_gentime(**self.args)

    def test_real_authenticated_timestamp_and_historical_custody(self):
        result=self.verify()
        self.assertTrue(result[0],result)

    def test_wrong_imprint(self):
        self.h.v92["exact_evidence_bytes"]+=b"tamper"
        self.assertEqual(self.verify(),(False,"V92_RFC3161_EVIDENCE_IMPRINT_OR_CHAIN_INVALID"))

    def test_wrong_signed_time_pin(self):
        self.args["independently_pinned_extracted_gen_time"]="2000-01-01T00:00:00+00:00"
        self.assertEqual(self.verify(),(False,"EXTRACTED_GENTIME_EXTERNAL_PIN_MISMATCH"))

    def test_wrong_custody_signature(self):
        self.h.receipts[0]["signature"]=self.h.receipts[1]["signature"]
        self.args["v93_parameters"]["independently_pinned_custody_sha256"]=_digest(self.h.receipts)
        self.assertEqual(self.verify(),(False,"V93_UNTRUSTED_OR_INVALID_HISTORICAL_TSA_EVIDENCE"))

    def test_runtime_gate_denial(self):
        self.assertEqual(self.verify((False,"RUNTIME_DENIAL")),(False,"V92_V91_RUNTIME_DENIAL"))
