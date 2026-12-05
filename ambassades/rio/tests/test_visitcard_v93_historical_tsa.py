"""RIO v9.3 historical TSA certificate, CRL and custody regressions.

NOTE: positive certificate-chain tests mock v9.2 OpenSSL AFTER checking
the v9.3 real cryptography certificate/CRL/signature boundary.
They are NOT an end-to-end certified RFC3161 integration test.
"""
import base64
import hashlib
from datetime import datetime,timedelta,timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID,NameOID
from test_visitcard_v92_rfc3161 import V92Rfc3161Tests
from visitcard_v74_trusted_time import _digest
from visitcard_v93_historical_tsa import (
    DOMAIN,SCOPE,verify_historical_tsa_certificates,execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def public_bytes(key):
    return key.public_key().public_bytes(
        serialization.Encoding.Raw,serialization.PublicFormat.Raw)


class V93HistoricalTSATests(unittest.TestCase):
    def setUp(self):
        self.f=V92Rfc3161Tests("test_synthetic_response_is_not_accepted")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.now=datetime.now(timezone.utc).replace(microsecond=0)
        self.gen=self.now-timedelta(minutes=2)
        self.root_key=Ed25519PrivateKey.generate()
        self.signer_key=Ed25519PrivateKey.generate()
        self.name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                                 "RIO v93 root fixture")])
        self.signer_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                                       "RIO v93 signer fixture")])
        self.root=(x509.CertificateBuilder()
            .subject_name(self.name).issuer_name(self.name)
            .public_key(self.root_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(self.gen-timedelta(days=1))
            .not_valid_after(self.now+timedelta(days=10))
            .add_extension(x509.BasicConstraints(ca=True,path_length=None),
                           critical=True)
            .sign(self.root_key,algorithm=None))
        self.signer=self.make_signer()
        self.crl=self.make_crl()
        self.private={
            "external-crl-archivist-a":Ed25519PrivateKey.generate(),
            "external-crl-archivist-b":Ed25519PrivateKey.generate(),
        }
        self.keys={n:public_bytes(k) for n,k in self.private.items()}
        self.v92=self.f.args()
        root_pem=self.root.public_bytes(serialization.Encoding.PEM)
        self.v92["tsa_root_certificate_pem"]=root_pem
        self.v92["independently_pinned_tsa_root_sha256"] = sha(
            self.root.public_bytes(serialization.Encoding.DER))
        self.update_crl()
        self.receipts=self.sign_receipts()
        self.pin=_digest(self.receipts)

    def make_signer(self,valid_from=None,eku=True):
        builder=(x509.CertificateBuilder()
            .subject_name(self.signer_name).issuer_name(self.name)
            .public_key(self.signer_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(self.gen-timedelta(days=1)
                              if valid_from is None else valid_from)
            .not_valid_after(self.now+timedelta(days=10))
            .add_extension(x509.BasicConstraints(ca=False,path_length=None),
                           critical=True)
            .add_extension(x509.KeyUsage(
                digital_signature=True,content_commitment=False,
                key_encipherment=False,data_encipherment=False,
                key_agreement=False,key_cert_sign=False,crl_sign=False,
                encipher_only=False,decipher_only=False),critical=True))
        if eku:
            builder=builder.add_extension(x509.ExtendedKeyUsage(
                [ExtendedKeyUsageOID.TIME_STAMPING]),critical=True)
        return builder.sign(self.root_key,algorithm=None)

    def make_crl(self,revoked_at=None,other_key=None):
        key=self.root_key if other_key is None else other_key
        builder=(x509.CertificateRevocationListBuilder()
            .issuer_name(self.name)
            .last_update(self.now-timedelta(minutes=5))
            .next_update(self.now+timedelta(days=1)))
        if revoked_at is not None:
            builder=builder.add_revoked_certificate(
                x509.RevokedCertificateBuilder()
                .serial_number(self.signer.serial_number)
                .revocation_date(revoked_at).build())
        return builder.sign(key,algorithm=None)

    def update_crl(self):
        pem=self.crl.public_bytes(serialization.Encoding.PEM)
        self.v92["validated_crls_pem"]=pem
        self.v92["independently_pinned_crls_sha256"]=sha(pem)

    def sign_receipts(self):
        result=[]
        for name,key in self.private.items():
            p={"version":1,"scope":SCOPE,"witness_id":name,
               "tsa_reply_sha256":self.v92[
                   "independently_pinned_reply_sha256"],
               "signer_certificate_sha256":sha(self.signer.public_bytes(
                   serialization.Encoding.DER)),
               "issuer_certificate_sha256":sha(self.root.public_bytes(
                   serialization.Encoding.DER)),
               "crl_der_sha256":sha(self.crl.public_bytes(
                   serialization.Encoding.DER)),
               "claimed_gen_time":self.gen.isoformat(),
               "observed_at":self.now.isoformat(),"go13":"HOLD"}
            result.append({"payload":p,"signature":encoded(key.sign(
                DOMAIN+name.encode()+b"\x00"+_canonical(p)))})
        return result

    def params(self):
        return dict(
            v92_parameters=self.v92,
            tsa_signer_certificate_pem=self.signer.public_bytes(
                serialization.Encoding.PEM),
            pinned_signer_certificate_sha256=sha(self.signer.public_bytes(
                serialization.Encoding.DER)),
            tsa_issuer_certificate_pem=self.root.public_bytes(
                serialization.Encoding.PEM),
            pinned_issuer_certificate_sha256=sha(self.root.public_bytes(
                serialization.Encoding.DER)),
            historical_crl_pem=self.crl.public_bytes(serialization.Encoding.PEM),
            pinned_historical_crl_der_sha256=sha(self.crl.public_bytes(
                serialization.Encoding.DER)),
            claimed_gen_time=self.gen,
            trusted_now=self.now,
            independent_archivists=self.keys,
            custody_attestations=self.receipts,
            independently_pinned_custody_sha256=self.pin)

    def check(self,*,mock_v92=True,**changes):
        args=self.params()
        args.update(changes)
        if mock_v92:
            with patch("visitcard_v93_historical_tsa.verify_rfc3161_offline",
                       return_value=(True,"MOCKED_V92_NOT_REAL_TOKEN")):
                return verify_historical_tsa_certificates(**args)
        return verify_historical_tsa_certificates(**args)

    def test_signed_crl_and_historical_cert_chain(self):
        self.assertEqual(self.check(),(
            True,"VERIFIED_HISTORICAL_CERTS_INFORMATIONAL_GO13_HOLD"))

    def test_untrusted_synthetic_timestamp_fails_real_v92(self):
        self.assertFalse(self.check(mock_v92=False)[0])

    def test_signer_fingerprint_mismatch_denied(self):
        self.assertEqual(self.check(
            pinned_signer_certificate_sha256="f"*64)[1],
            "HISTORICAL_CERTIFICATE_OR_CRL_PIN_MISMATCH")

    def test_historical_crl_fingerprint_mismatch_denied(self):
        self.assertFalse(self.check(
            pinned_historical_crl_der_sha256="f"*64)[0])

    def test_wrong_issuer_signing_key_denied(self):
        self.crl=self.make_crl(other_key=Ed25519PrivateKey.generate())
        self.update_crl()
        self.receipts=self.sign_receipts()
        self.pin=_digest(self.receipts)
        self.assertEqual(self.check()[1],"UNTRUSTED_CRL_ISSUER_OR_SIGNATURE")

    def test_signer_revoked_before_gen_time_denied(self):
        self.crl=self.make_crl(revoked_at=self.gen-timedelta(minutes=1))
        self.update_crl()
        self.receipts=self.sign_receipts()
        self.pin=_digest(self.receipts)
        self.assertEqual(self.check()[1],
                         "TSA_SIGNER_REVOKED_AT_CLAIMED_GEN_TIME")

    def test_later_revocation_does_not_rewrite_historical_time(self):
        self.crl=self.make_crl(revoked_at=self.gen+timedelta(seconds=30))
        self.update_crl()
        self.receipts=self.sign_receipts()
        self.pin=_digest(self.receipts)
        self.assertTrue(self.check()[0])

    def test_signer_not_valid_at_generation_time(self):
        self.signer=self.make_signer(valid_from=self.gen+timedelta(minutes=1))
        self.receipts=self.sign_receipts()
        self.pin=_digest(self.receipts)
        self.assertEqual(self.check()[1],
                         "TSA_CERTIFICATE_NOT_VALID_AT_GEN_TIME")

    def test_signer_missing_timestamping_eku(self):
        self.signer=self.make_signer(eku=False)
        self.receipts=self.sign_receipts()
        self.pin=_digest(self.receipts)
        self.assertEqual(self.check()[1],"TSA_CERTIFICATE_USAGE_MISSING")

    def test_no_crl_matching_v92(self):
        other=dict(self.v92)
        other["independently_pinned_crls_sha256"]="e"*64
        self.assertEqual(self.check(v92_parameters=other)[1],
                         "CRL_NOT_SAME_AS_V92_TRUST_MATERIAL")

    def test_stale_crl_denied(self):
        self.assertFalse(self.check(
            trusted_now=self.now+timedelta(days=2))[0])

    def test_future_gen_time_denied(self):
        self.assertEqual(self.check(
            claimed_gen_time=self.now+timedelta(minutes=1))[1],
                         "CLAIMED_GENERATION_TIME_IN_FUTURE")

    def test_naive_generation_time_denied(self):
        self.assertFalse(self.check(
            claimed_gen_time=self.gen.replace(tzinfo=None))[0])

    def test_one_archivist_missing_denied(self):
        notes=self.receipts[:1]
        self.assertFalse(self.check(custody_attestations=notes,
            independently_pinned_custody_sha256=_digest(notes))[0])

    def test_reused_archivist_denied(self):
        notes=[self.receipts[0],self.receipts[0]]
        self.assertFalse(self.check(custody_attestations=notes,
            independently_pinned_custody_sha256=_digest(notes))[0])

    def test_forged_archivist_signature_denied(self):
        notes=[dict(x) for x in self.receipts]
        notes[0]["signature"]=notes[1]["signature"]
        self.assertFalse(self.check(custody_attestations=notes,
            independently_pinned_custody_sha256=_digest(notes))[0])

    def test_stale_custody_pin_denied(self):
        self.assertEqual(self.check(
            independently_pinned_custody_sha256="f"*64)[1],
            "INDEPENDENT_CUSTODY_PIN_MISMATCH")

    def test_archivist_cannot_reuse_tsa_root_key(self):
        reused=dict(self.keys)
        reused["external-crl-archivist-a"]=public_bytes(self.root_key)
        self.assertEqual(self.check(independent_archivists=reused)[1],
                         "CUSTODIAN_TSA_KEY_REUSE_BLOCKED")

    def test_archivist_cannot_reuse_tsa_signer_key(self):
        reused=dict(self.keys)
        reused["external-crl-archivist-b"]=public_bytes(self.signer_key)
        self.assertEqual(self.check(independent_archivists=reused)[1],
                         "CUSTODIAN_TSA_KEY_REUSE_BLOCKED")

    def test_original_go13_remains_locked(self):
        self.assertFalse(execution_permitted())
