"""RIO v9.2 offline RFC3161 reply verification against pinned TSA roots.

Two OpenSSL verification passes validate the ORIGINAL request (including
its nonce), and independently match the reply's imprint to exact evidence
bytes. A pinned CA root, explicit chain and CRL material are required.
No remote trust roots are downloaded. GO-13 DRAFT/HOLD/DENY.

This is an external OpenSSL verification boundary; not an original ASN.1
or CMS implementation and not a substitute for off-host CRL freshness.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import Any, Mapping

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from visitcard_v91_publication_log import verify_publication_log_checkpoint
from visitcard_release_review import _hex

MAX_EVIDENCE_BYTES = 16*1024*1024
MAX_REPLY_BYTES = 2*1024*1024
MAX_QUERY_BYTES = 64*1024
MAX_PEM_BYTES = 2*1024*1024
TIMEOUT_SECONDS = 15


def _bytes(value: Any, *, limit:int) -> bool:
    return isinstance(value,bytes) and 0<len(value)<=limit


def _openssl_verification(
    *, executable: str, root_pem: bytes, chain_pem: bytes,
    crls_pem: bytes, query_der: bytes, reply_der: bytes,
    evidence: bytes, timeout: int,
) -> tuple[bool,str]:
    """Two *independent* OpenSSL ts verify checks; no shell and no network."""
    with tempfile.TemporaryDirectory(prefix="rio_v92_") as folder:
        root=Path(folder)
        files={
            "trust":root_pem+b"\n"+crls_pem,
            "chain":chain_pem,
            "request":query_der,
            "response":reply_der,
            "evidence":evidence,
        }
        paths={}
        for name,value in files.items():
            dest=root/name
            dest.write_bytes(value)
            dest.chmod(0o600)
            paths[name]=str(dest)

        common=[
            executable,"ts","-verify","-in",paths["response"],
            "-CAfile",paths["trust"],"-untrusted",paths["chain"],
            "-crl_check","-crl_check_all",
        ]
        for option,argument in (
            ("-queryfile",paths["request"]),
            ("-data",paths["evidence"]),
        ):
            completed=subprocess.run(
                common+[option,argument],
                stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                timeout=timeout,check=False,
                stdin=subprocess.DEVNULL,
            )
            if completed.returncode!=0:
                return False,(
                    "RFC3161_REQUEST_NONCE_OR_CHAIN_INVALID"
                    if option=="-queryfile"
                    else "RFC3161_EVIDENCE_IMPRINT_OR_CHAIN_INVALID"
                )
        return True,"VERIFIED_RFC3161_OFFLINE_INFORMATIONAL_GO13_HOLD"


def verify_rfc3161_offline(*,
    v91_parameters: Mapping[str,Any],
    tsa_reply_der: bytes,
    original_request_der: bytes,
    exact_evidence_bytes: bytes,
    tsa_root_certificate_pem: bytes,
    independently_pinned_tsa_root_sha256: str,
    tsa_intermediate_and_signer_pem: bytes,
    independently_pinned_chain_sha256: str,
    validated_crls_pem: bytes,
    independently_pinned_crls_sha256: str,
    independently_pinned_reply_sha256: str,
    independently_pinned_request_sha256: str,
    openssl_executable: str | None = None,
) -> tuple[bool,str]:
    """Verify cryptographically with OpenSSL; never grant release authority.

    Distinct root/chain/CRL bytes and pinned digests MUST originate from
    an external trust operator. This module does not fetch or certify them.
    """
    try:
        if (not isinstance(v91_parameters,Mapping)
            or not _bytes(tsa_reply_der,limit=MAX_REPLY_BYTES)
            or not _bytes(original_request_der,limit=MAX_QUERY_BYTES)
            or not _bytes(exact_evidence_bytes,limit=MAX_EVIDENCE_BYTES)
            or not _bytes(tsa_root_certificate_pem,limit=MAX_PEM_BYTES)
            or not _bytes(tsa_intermediate_and_signer_pem,limit=MAX_PEM_BYTES)
            or not _bytes(validated_crls_pem,limit=MAX_PEM_BYTES)
            or any(not _hex(pin) or pin!=pin.lower() for pin in (
                independently_pinned_tsa_root_sha256,
                independently_pinned_chain_sha256,
                independently_pinned_crls_sha256,
                independently_pinned_reply_sha256,
                independently_pinned_request_sha256))):
            return False,"INVALID_V92_CONFIGURATION"

        root=x509.load_pem_x509_certificate(tsa_root_certificate_pem)
        root_der=root.public_bytes(serialization.Encoding.DER)
        if (hashlib.sha256(root_der).hexdigest()!=
            independently_pinned_tsa_root_sha256):
            return False,"TSA_ROOT_PIN_MISMATCH"
        if (hashlib.sha256(tsa_intermediate_and_signer_pem).hexdigest()!=
            independently_pinned_chain_sha256
            or hashlib.sha256(validated_crls_pem).hexdigest()!=
            independently_pinned_crls_sha256):
            return False,"TSA_CHAIN_OR_CRL_PIN_MISMATCH"
        if (hashlib.sha256(tsa_reply_der).hexdigest()!=
            independently_pinned_reply_sha256
            or hashlib.sha256(original_request_der).hexdigest()!=
            independently_pinned_request_sha256):
            return False,"RFC3161_REQUEST_OR_REPLY_PIN_MISMATCH"
        # Strongly limit CRL input shape: at least one PEM CRL must parse.
        if (b"-----BEGIN X509 CRL-----" not in validated_crls_pem or
            b"-----END X509 CRL-----" not in validated_crls_pem):
            return False,"TSA_CRL_NOT_PRESENT"
        for segment in validated_crls_pem.split(
                b"-----END X509 CRL-----")[:-1]:
            x509.load_pem_x509_crl(
                segment.split(b"-----BEGIN X509 CRL-----")[-1].join(
                    (b"-----BEGIN X509 CRL-----",b"-----END X509 CRL-----")))
        ok, reason=verify_publication_log_checkpoint(**v91_parameters)
        if not ok:
            return False,"V91_"+reason

        if openssl_executable is None:
            executable=shutil.which("openssl")
        else:
            if (not isinstance(openssl_executable,str)
                or not Path(openssl_executable).is_absolute()
                or not Path(openssl_executable).is_file()):
                return False,"OPENSSL_BINARY_UNTRUSTED"
            executable=openssl_executable
        if not executable:
            return False,"OPENSSL_BINARY_UNAVAILABLE"
        return _openssl_verification(
            executable=executable,root_pem=tsa_root_certificate_pem,
            chain_pem=tsa_intermediate_and_signer_pem,
            crls_pem=validated_crls_pem,
            query_der=original_request_der,reply_der=tsa_reply_der,
            evidence=exact_evidence_bytes,timeout=TIMEOUT_SECONDS)
    except (ValueError,TypeError,KeyError,AttributeError,OSError,
            subprocess.TimeoutExpired,subprocess.SubprocessError):
        return False,"RFC3161_VERIFICATION_FAILED_CLOSED"


def execution_permitted(*_args:Any,**_kwargs:Any)->bool:
    return False
