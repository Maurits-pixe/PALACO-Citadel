"""RIO v9.2 offline RFC3161 gateway: pin, chain and nonce regressions.

Synthetic OpenSSL success mocks test orchestration ONLY, not authenticity.
Real signed RFC3161 response and CRL-chain integration are external gates.
"""
import hashlib
from datetime import datetime,timedelta,timezone
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID

from test_visitcard_v91_publication_log import V91PublicationLogTests
from visitcard_v74_trusted_time import _digest
from visitcard_v92_rfc3161 import (
    verify_rfc3161_offline,_openssl_verification,execution_permitted,
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class V92Rfc3161Tests(unittest.TestCase):
    def setUp(self):
        self.f=V91PublicationLogTests("test_signed_full_history_checkpoint")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        key=Ed25519PrivateKey.generate()
        name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Test TSA Root")])
        now=datetime.now(timezone.utc)
        self.root=(x509.CertificateBuilder().subject_name(name)
            .issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now-timedelta(days=1))
            .not_valid_after(now+timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True,path_length=None),
                           critical=True)
            .sign(key,algorithm=None))
        self.root_pem=self.root.public_bytes(serialization.Encoding.PEM)
        self.root_pin=sha(self.root.public_bytes(serialization.Encoding.DER))
        self.crl=(x509.CertificateRevocationListBuilder()
            .issuer_name(name).last_update(now-timedelta(minutes=1))
            .next_update(now+timedelta(days=1))
            .sign(key,algorithm=None)).public_bytes(serialization.Encoding.PEM)
        self.chain=self.root_pem
        self.reply=b"synthetic-rfc3161-REPLY-UNTRUSTED"
        self.request=b"synthetic-rfc3161-REQUEST-UNTRUSTED"
        self.evidence=b"exact-canonical-publication-evidence"
        self.openssl="/bin/false"

    def v91(self):
        f=self.f
        return dict(
            v90_parameters=f.v90(),
            independently_pinned_previous_leaves=f.previous,
            published_leaves=f.log,
            independently_pinned_previous_size=len(f.previous),
            independently_pinned_previous_root_sha256=f.checkpoints[0][
                "payload"]["predecessor_root_sha256"],
            checkpoint_witness_keys=f.keys,
            checkpoint_attestations=f.checkpoints,
            independently_pinned_checkpoint_sha256=f.pin,
            trusted_now=f.f.f.f.now,
        )

    def args(self):
        return dict(
            v91_parameters=self.v91(),
            tsa_reply_der=self.reply,
            original_request_der=self.request,
            exact_evidence_bytes=self.evidence,
            tsa_root_certificate_pem=self.root_pem,
            independently_pinned_tsa_root_sha256=self.root_pin,
            tsa_intermediate_and_signer_pem=self.chain,
            independently_pinned_chain_sha256=sha(self.chain),
            validated_crls_pem=self.crl,
            independently_pinned_crls_sha256=sha(self.crl),
            independently_pinned_reply_sha256=sha(self.reply),
            independently_pinned_request_sha256=sha(self.request),
            openssl_executable=self.openssl,
        )

    def check(self,**changes):
        kwargs=self.args()
        kwargs.update(changes)
        return verify_rfc3161_offline(**kwargs)

    def test_synthetic_response_is_not_accepted(self):
        self.assertFalse(self.check()[0])

    def test_wrong_trust_root_pin_denied(self):
        self.assertEqual(self.check(
            independently_pinned_tsa_root_sha256="f"*64)[1],
            "TSA_ROOT_PIN_MISMATCH")

    def test_wrong_chain_pin_denied(self):
        self.assertEqual(self.check(
            independently_pinned_chain_sha256="f"*64)[1],
            "TSA_CHAIN_OR_CRL_PIN_MISMATCH")

    def test_wrong_crl_pin_denied(self):
        self.assertEqual(self.check(
            independently_pinned_crls_sha256="f"*64)[1],
            "TSA_CHAIN_OR_CRL_PIN_MISMATCH")

    def test_wrong_reply_pin_denied(self):
        self.assertEqual(self.check(
            independently_pinned_reply_sha256="f"*64)[1],
            "RFC3161_REQUEST_OR_REPLY_PIN_MISMATCH")

    def test_wrong_request_pin_denied(self):
        self.assertEqual(self.check(
            independently_pinned_request_sha256="f"*64)[1],
            "RFC3161_REQUEST_OR_REPLY_PIN_MISMATCH")

    def test_empty_crl_denied(self):
        self.assertFalse(self.check(validated_crls_pem=b"")[0])

    def test_malformed_crl_denied(self):
        fake=b"-----BEGIN X509 CRL-----\nZg==\n-----END X509 CRL-----"
        self.assertFalse(self.check(
            validated_crls_pem=fake,
            independently_pinned_crls_sha256=sha(fake))[0])

    def test_unsupported_openssl_binary_denied(self):
        self.assertEqual(self.check(openssl_executable="openssl")[1],
                         "OPENSSL_BINARY_UNTRUSTED")

    def test_untrusted_v91_log_denied(self):
        p=self.v91()
        p["independently_pinned_checkpoint_sha256"]="f"*64
        self.assertFalse(self.check(v91_parameters=p)[0])

    def test_request_nonce_verification_invoked_first(self):
        with patch("visitcard_v92_rfc3161.subprocess.run",
                   return_value=subprocess.CompletedProcess([],0,b"OK",b"")) as run:
            ok,reason=_openssl_verification(
                executable="/usr/bin/openssl",
                root_pem=self.root_pem,chain_pem=self.chain,
                crls_pem=self.crl,query_der=self.request,
                reply_der=self.reply,evidence=self.evidence,timeout=2)
        self.assertTrue(ok,reason)
        self.assertEqual(run.call_count,2)
        first=run.call_args_list[0].args[0]
        second=run.call_args_list[1].args[0]
        self.assertIn("-queryfile",first)
        self.assertNotIn("-data",first)
        self.assertIn("-data",second)
        self.assertNotIn("-queryfile",second)
        self.assertIn("-crl_check_all",first)
        self.assertIn("-CAfile",first)

    def test_query_nonce_failure_stops_second_pass(self):
        with patch("visitcard_v92_rfc3161.subprocess.run",
                   return_value=subprocess.CompletedProcess([],1,b"",b"fail")) as run:
            result=_openssl_verification(
                executable="/usr/bin/openssl",
                root_pem=self.root_pem,chain_pem=self.chain,
                crls_pem=self.crl,query_der=self.request,
                reply_der=self.reply,evidence=self.evidence,timeout=2)
        self.assertEqual(result[1],"RFC3161_REQUEST_NONCE_OR_CHAIN_INVALID")
        self.assertEqual(run.call_count,1)

    def test_exact_imprint_failure_denied(self):
        side=[
            subprocess.CompletedProcess([],0,b"OK",b""),
            subprocess.CompletedProcess([],1,b"",b"fail"),
        ]
        with patch("visitcard_v92_rfc3161.subprocess.run",side_effect=side):
            result=_openssl_verification(
                executable="/usr/bin/openssl",
                root_pem=self.root_pem,chain_pem=self.chain,
                crls_pem=self.crl,query_der=self.request,
                reply_der=self.reply,evidence=self.evidence,timeout=2)
        self.assertEqual(result[1],"RFC3161_EVIDENCE_IMPRINT_OR_CHAIN_INVALID")

    def test_subprocess_timeout_fails_closed(self):
        with patch("visitcard_v92_rfc3161.subprocess.run",
                   side_effect=subprocess.TimeoutExpired("openssl",2)):
            self.assertFalse(self.check(openssl_executable="/bin/false")[0])

    def test_boolean_pin_denied(self):
        self.assertFalse(self.check(independently_pinned_reply_sha256=True)[0])

    def test_no_production_permissions(self):
        self.assertFalse(execution_permitted())
