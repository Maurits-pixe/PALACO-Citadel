"""RIO v9.5 real offline RFC 3161 OpenSSL integration regression suite.

Generates an ephemeral test CA, TSA signer, signed CRL, nonce-bearing
timestamp query and a *real cryptographically signed* TimeStampResp.
No external keys, trust service, network or production authority.

Tests exercise the REAL v9.2 dual ts-verify and v9.4 CMS/genTime
extractor, without mocking OpenSSL verification. A locally generated
test CA is not an independently trusted production TSA.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID,NameOID

from visitcard_v92_rfc3161 import _openssl_verification
from visitcard_v94_authenticated_gentime import (
    _extract_and_verify,_time_from_verified_response,execution_permitted,
)


def run_openssl(binary: str, *args:str) -> subprocess.CompletedProcess:
    return subprocess.run([binary,*map(str,args)],
        stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,timeout=15,check=False)


class V95RealRfc3161IntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.openssl=shutil.which("openssl")
        if cls.openssl is None:
            raise AssertionError("OpenSSL is mandatory for v9.5 integration")
        cls.tmp=tempfile.TemporaryDirectory(prefix="rio_v95_real_")
        cls.dir=Path(cls.tmp.name)
        try:
            now=datetime.now(timezone.utc)
            root_private=rsa.generate_private_key(
                public_exponent=65537,key_size=2048)
            tsa_private=rsa.generate_private_key(
                public_exponent=65537,key_size=2048)
            cls.root_private=root_private
            root_name=x509.Name([x509.NameAttribute(
                NameOID.COMMON_NAME,"RIO V95 EPHEMERAL TEST CA")])
            tsa_name=x509.Name([x509.NameAttribute(
                NameOID.COMMON_NAME,"RIO V95 EPHEMERAL TEST TSA")])
            root=(x509.CertificateBuilder().subject_name(root_name)
                .issuer_name(root_name)
                .public_key(root_private.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now-timedelta(days=1))
                .not_valid_after(now+timedelta(days=3))
                .add_extension(x509.BasicConstraints(
                    ca=True,path_length=None),critical=True)
                .add_extension(x509.KeyUsage(
                    digital_signature=True,content_commitment=False,
                    key_encipherment=False,data_encipherment=False,
                    key_agreement=False,key_cert_sign=True,crl_sign=True,
                    encipher_only=False,decipher_only=False),critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(
                    root_private.public_key()),critical=False)
                .sign(root_private,hashes.SHA256()))
            tsa=(x509.CertificateBuilder().subject_name(tsa_name)
                .issuer_name(root_name)
                .public_key(tsa_private.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now-timedelta(days=1))
                .not_valid_after(now+timedelta(days=3))
                .add_extension(x509.BasicConstraints(
                    ca=False,path_length=None),critical=True)
                .add_extension(x509.KeyUsage(
                    digital_signature=True,content_commitment=False,
                    key_encipherment=False,data_encipherment=False,
                    key_agreement=False,key_cert_sign=False,crl_sign=False,
                    encipher_only=False,decipher_only=False),critical=True)
                .add_extension(x509.ExtendedKeyUsage([
                    ExtendedKeyUsageOID.TIME_STAMPING]),critical=True)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(
                    tsa_private.public_key()),critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    root_private.public_key()),critical=False)
                .sign(root_private,hashes.SHA256()))
            crl=(x509.CertificateRevocationListBuilder()
                .issuer_name(root_name)
                .last_update(now-timedelta(hours=1))
                .next_update(now+timedelta(days=2))
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    root_private.public_key()),critical=False)
                .sign(root_private,hashes.SHA256()))
            cls.root_pem=root.public_bytes(serialization.Encoding.PEM)
            cls.chain_pem=tsa.public_bytes(serialization.Encoding.PEM)
            cls.crl_pem=crl.public_bytes(serialization.Encoding.PEM)
            cls.tsa_serial=tsa.serial_number
            cls.root_name=root_name
            cls.signer_pin=hashlib.sha256(tsa.public_bytes(
                serialization.Encoding.DER)).hexdigest()
            cls.evidence=b"RIO v9.5 genuine signed offline TSA fixture - GO13 HOLD"
            cls.write("root.pem",cls.root_pem)
            cls.write("tsa.pem",cls.chain_pem)
            cls.write("tsa.key",tsa_private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption()))
            cls.write("crl.pem",cls.crl_pem)
            cls.write("trust.pem",cls.root_pem+b"\n"+cls.crl_pem)
            cls.write("source.bin",cls.evidence)
            cls.write("serial",b"01\n")
            config=f"""[ tsa ]
default_tsa = offline_test_tsa
[ offline_test_tsa ]
serial = {cls.dir/'serial'}
crypto_device = builtin
signer_cert = {cls.dir/'tsa.pem'}
certs = {cls.dir/'root.pem'}
signer_key = {cls.dir/'tsa.key'}
signer_digest = sha256
ess_cert_id_alg = sha256
default_policy = 1.3.6.1.4.1.55555.95
digests = sha256
accuracy = secs:1
ordering = yes
tsa_name = yes
ess_cert_id_chain = no
"""
            cls.write("tsa.cnf",config.encode())
            cls.require("ts","-query","-data",
                str(cls.dir/"source.bin"),"-sha256","-cert",
                "-out",str(cls.dir/"query.der"))
            cls.require("ts","-reply","-config",
                str(cls.dir/"tsa.cnf"),"-queryfile",
                str(cls.dir/"query.der"),"-out",str(cls.dir/"response.der"))
            cls.request=(cls.dir/"query.der").read_bytes()
            cls.response=(cls.dir/"response.der").read_bytes()
        except BaseException:
            cls.tmp.cleanup()
            raise

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    @classmethod
    def write(cls,name,data):
        (cls.dir/name).write_bytes(data)

    @classmethod
    def require(cls,*args):
        p=run_openssl(cls.openssl,*args)
        if p.returncode!=0:
            raise AssertionError(
                f"OpenSSL fixture generation failed: {args}: "
                +p.stderr.decode("utf-8","replace")[-1400:])
        return p

    def verify(self,*,request=None,response=None,evidence=None,
               root=None,chain=None,crl=None):
        return _openssl_verification(
            executable=self.openssl,
            root_pem=self.root_pem if root is None else root,
            chain_pem=self.chain_pem if chain is None else chain,
            crls_pem=self.crl_pem if crl is None else crl,
            query_der=self.request if request is None else request,
            reply_der=self.response if response is None else response,
            evidence=self.evidence if evidence is None else evidence,
            timeout=15)

    def test_real_signed_response_two_openssl_verification_passes(self):
        self.assertEqual(self.verify(),(
            True,"VERIFIED_RFC3161_OFFLINE_INFORMATIONAL_GO13_HOLD"))

    def test_real_cms_signer_and_gentime_extraction(self):
        valid,reason,time=_extract_and_verify(
            executable=self.openssl,reply=self.response,
            expected_signer_sha256=self.signer_pin)
        self.assertTrue(valid,reason)
        self.assertIsNotNone(time)
        self.assertLess(abs((
            datetime.now(timezone.utc)-time).total_seconds()),120)

    def test_wrong_evidence_imprint_denied_by_real_openssl(self):
        self.assertEqual(self.verify(evidence=self.evidence+b"tampered")[1],
                         "RFC3161_EVIDENCE_IMPRINT_OR_CHAIN_INVALID")

    def test_wrong_nonce_request_denied_by_real_openssl(self):
        self.write("alternate.bin",self.evidence)
        self.require("ts","-query","-data",
            str(self.dir/"alternate.bin"),"-sha256","-cert",
            "-out",str(self.dir/"alternate.der"))
        bad=(self.dir/"alternate.der").read_bytes()
        self.assertNotEqual(bad,self.request)
        self.assertEqual(self.verify(request=bad)[1],
                         "RFC3161_REQUEST_NONCE_OR_CHAIN_INVALID")

    def test_tampered_signed_reply_denied_by_real_openssl(self):
        altered=bytearray(self.response)
        altered[len(altered)//2]^=1
        self.assertFalse(self.verify(response=bytes(altered))[0])

    def test_wrong_trust_root_denied_by_real_openssl(self):
        self.assertFalse(self.verify(root=self.chain_pem)[0])

    def test_real_signer_certificate_pin_mismatch_denied(self):
        result=_extract_and_verify(
            executable=self.openssl,reply=self.response,
            expected_signer_sha256="f"*64)
        self.assertEqual(result[:2],
                         (False,"CMS_SIGNER_IDENTITY_MISMATCH"))

    def test_real_cms_broken_response_denied(self):
        result=_extract_and_verify(
            executable=self.openssl,reply=b"not-rfc3161",
            expected_signer_sha256=self.signer_pin)
        self.assertFalse(result[0])

    def test_real_gen_time_text_parser_matches_openssl(self):
        result=self.require("ts","-reply","-in",
                            str(self.dir/"response.der"),"-text")
        timestamp=_time_from_verified_response(result.stdout)
        self.assertEqual(timestamp.tzinfo,timezone.utc)

    def test_revoked_signer_rejected_by_real_openssl(self):
        now=datetime.now(timezone.utc)
        revoked=(x509.RevokedCertificateBuilder()
            .serial_number(self.tsa_serial)
            .revocation_date(now-timedelta(minutes=2)).build())
        signed=(x509.CertificateRevocationListBuilder()
            .issuer_name(self.root_name)
            .last_update(now-timedelta(hours=1))
            .next_update(now+timedelta(days=1))
            .add_revoked_certificate(revoked)
            .sign(self.root_private,hashes.SHA256()))
        self.assertFalse(self.verify(crl=signed.public_bytes(
            serialization.Encoding.PEM))[0])

    def test_hold_never_grants_execution(self):
        self.assertFalse(execution_permitted())
