"""RIO v9.3 historical TSA certificate and independently attested CRL review.

Revalidates the v9.2 RFC3161 OpenSSL boundary, exact pinned TSA signer and
issuer certificates, authenticates the issuer's signed CRL, checks certificate
validity at a claimed UTC token generation time, and requires two disjoint
Ed25519 archival witness signatures. This does NOT extract/bind genTime from
the DER timestamp token and cannot establish historical non-revocation from
a newer CRL alone. GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Mapping

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509.oid import ExtendedKeyUsageOID

from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_v92_rfc3161 import verify_rfc3161_offline
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

DOMAIN=b"PALACO-RIO-V93-CRL-HISTORICAL-CUSTODY\x00"
SCOPE="RIO-VISITCARD-V9.3-CRL-CUSTODY"
FIELDS={"version","scope","witness_id","tsa_reply_sha256",
        "signer_certificate_sha256","issuer_certificate_sha256",
        "crl_der_sha256","claimed_gen_time","observed_at","go13"}
MAX_CERT_BYTES=512*1024
MAX_CRL_BYTES=2*1024*1024
MAX_RECEIPT_BYTES=8192


def _fingerprint(cert:x509.Certificate)->str:
    return hashlib.sha256(cert.public_bytes(
        serialization.Encoding.DER)).hexdigest()


def _utc(value:datetime)->datetime:
    if not isinstance(value,datetime) or value.tzinfo is None:
        raise ValueError("naive timestamp")
    return value.astimezone(timezone.utc)


def _valid_at(cert:x509.Certificate,moment:datetime)->bool:
    return cert.not_valid_before_utc<=moment<=cert.not_valid_after_utc


def verify_historical_tsa_certificates(*,
    v92_parameters:Mapping[str,Any],
    tsa_signer_certificate_pem:bytes,
    pinned_signer_certificate_sha256:str,
    tsa_issuer_certificate_pem:bytes,
    pinned_issuer_certificate_sha256:str,
    historical_crl_pem:bytes,
    pinned_historical_crl_der_sha256:str,
    claimed_gen_time:datetime,
    trusted_now:datetime,
    independent_archivists:Mapping[str,bytes],
    custody_attestations:list[dict],
    independently_pinned_custody_sha256:str,
)->tuple[bool,str]:
    try:
        if (not isinstance(v92_parameters,Mapping)
            or any(not isinstance(item,bytes) or not item or
                   len(item)>limit for item,limit in (
                       (tsa_signer_certificate_pem,MAX_CERT_BYTES),
                       (tsa_issuer_certificate_pem,MAX_CERT_BYTES),
                       (historical_crl_pem,MAX_CRL_BYTES)))
            or not isinstance(independent_archivists,Mapping)
            or len(independent_archivists)!=2
            or not isinstance(custody_attestations,list)
            or len(custody_attestations)!=2
            or any(not _hex(value) or value!=value.lower() for value in (
                pinned_signer_certificate_sha256,
                pinned_issuer_certificate_sha256,
                pinned_historical_crl_der_sha256,
                independently_pinned_custody_sha256))):
            return False,"INVALID_V93_CONFIGURATION"
        timestamp=_utc(claimed_gen_time)
        observed_now=_utc(trusted_now)
        if timestamp>observed_now:
            return False,"CLAIMED_GENERATION_TIME_IN_FUTURE"

        signer=x509.load_pem_x509_certificate(tsa_signer_certificate_pem)
        issuer=x509.load_pem_x509_certificate(tsa_issuer_certificate_pem)
        root=x509.load_pem_x509_certificate(
            v92_parameters["tsa_root_certificate_pem"])
        crl=x509.load_pem_x509_crl(historical_crl_pem)
        if (_fingerprint(signer)!=pinned_signer_certificate_sha256 or
            _fingerprint(issuer)!=pinned_issuer_certificate_sha256 or
            hashlib.sha256(crl.public_bytes(
                serialization.Encoding.DER)).hexdigest()!=
                pinned_historical_crl_der_sha256):
            return False,"HISTORICAL_CERTIFICATE_OR_CRL_PIN_MISMATCH"
        if (_fingerprint(root)!=v92_parameters[
                "independently_pinned_tsa_root_sha256"]):
            return False,"TSA_ROOT_CROSS_BINDING_MISMATCH"
        try:
            signer.verify_directly_issued_by(issuer)
            if _fingerprint(issuer)!=_fingerprint(root):
                issuer.verify_directly_issued_by(root)
            if not issuer.extensions.get_extension_for_class(
                x509.BasicConstraints).value.ca:
                return False,"TSA_ISSUER_NOT_CA"
        except (ValueError,TypeError,InvalidSignature,x509.ExtensionNotFound):
            return False,"TSA_CERTIFICATE_PATH_INVALID"
        if not (_valid_at(signer,timestamp) and
                _valid_at(issuer,timestamp) and
                _valid_at(root,timestamp)):
            return False,"TSA_CERTIFICATE_NOT_VALID_AT_GEN_TIME"
        try:
            eku=signer.extensions.get_extension_for_class(
                x509.ExtendedKeyUsage)
            if (not eku.critical or list(eku.value)!=[
                ExtendedKeyUsageOID.TIME_STAMPING]):
                return False,"TSA_TIME_STAMPING_EKU_INVALID"
            usage=signer.extensions.get_extension_for_class(
                x509.KeyUsage).value
            if not usage.digital_signature:
                return False,"TSA_DIGITAL_SIGNATURE_USAGE_INVALID"
        except x509.ExtensionNotFound:
            return False,"TSA_CERTIFICATE_USAGE_MISSING"
        if (crl.issuer!=issuer.subject or
            not crl.is_signature_valid(issuer.public_key())):
            return False,"UNTRUSTED_CRL_ISSUER_OR_SIGNATURE"
        if not crl.last_update_utc<=observed_now<=crl.next_update_utc:
            return False,"CRL_NOT_CURRENT_AT_VERIFICATION"
        if (hashlib.sha256(historical_crl_pem).hexdigest()!=
            v92_parameters["independently_pinned_crls_sha256"]):
            return False,"CRL_NOT_SAME_AS_V92_TRUST_MATERIAL"
        for revoked in crl:
            if (revoked.serial_number==signer.serial_number and
                revoked.revocation_date_utc<=timestamp):
                return False,"TSA_SIGNER_REVOKED_AT_CLAIMED_GEN_TIME"

        names=list(independent_archivists)
        keys=list(independent_archivists.values())
        if (len(set(names))!=2 or len(set(keys))!=2
            or any(not isinstance(n,str) or not 1<=len(n)<=128
                   for n in names)
            or any(not isinstance(k,bytes) or len(k)!=32 for k in keys)):
            return False,"INDEPENDENT_ARCHIVIST_ROOTS_INVALID"
        # The custodian attestations must not be writable with a TSA key.
        tsa_raw_keys=set()
        for cert in (signer,issuer,root):
            public=cert.public_key()
            if isinstance(public,Ed25519PublicKey):
                tsa_raw_keys.add(public.public_bytes(
                    serialization.Encoding.Raw,
                    serialization.PublicFormat.Raw))
        if any(key in tsa_raw_keys for key in keys):
            return False,"CUSTODIAN_TSA_KEY_REUSE_BLOCKED"
        digest=_digest(custody_attestations)
        if digest!=independently_pinned_custody_sha256:
            return False,"INDEPENDENT_CUSTODY_PIN_MISMATCH"
        expected={
            "tsa_reply_sha256":v92_parameters[
                "independently_pinned_reply_sha256"],
            "signer_certificate_sha256":pinned_signer_certificate_sha256,
            "issuer_certificate_sha256":pinned_issuer_certificate_sha256,
            "crl_der_sha256":pinned_historical_crl_der_sha256,
            "claimed_gen_time":timestamp.isoformat(),
        }
        seen=set()
        for item in custody_attestations:
            if (not isinstance(item,dict) or
                set(item)!={"payload","signature"} or
                not isinstance(item["payload"],dict) or
                set(item["payload"])!=FIELDS or
                len(_canonical(item))>MAX_RECEIPT_BYTES):
                return False,"CUSTODY_RECEIPT_MALFORMED"
            p=item["payload"]
            signer_id=p["witness_id"]
            if signer_id not in independent_archivists or signer_id in seen:
                return False,"CUSTODY_WITNESS_REUSE_OR_MISSING"
            if (type(p["version"]) is not int or p["version"]!=1
                or p["scope"]!=SCOPE or p["go13"]!="HOLD"
                or any(p.get(name)!=value for name,value in expected.items())):
                return False,"CUSTODY_EVIDENCE_BINDING_INVALID"
            event=datetime.fromisoformat(p["observed_at"])
            if (_utc(event)>observed_now or
                (observed_now-_utc(event)).total_seconds()>300):
                return False,"CUSTODY_RECEIPT_STALE_OR_FUTURE"
            Ed25519PublicKey.from_public_bytes(
                independent_archivists[signer_id]).verify(
                    _sig(item["signature"]),
                    DOMAIN+signer_id.encode()+b"\x00"+_canonical(p))
            seen.add(signer_id)
        if seen!=set(independent_archivists):
            return False,"INDEPENDENT_CUSTODY_QUORUM_INCOMPLETE"

        verified,reason=verify_rfc3161_offline(**v92_parameters)
        if not verified:
            return False,"V92_"+reason
        return True,"VERIFIED_HISTORICAL_CERTS_INFORMATIONAL_GO13_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,
            InvalidSignature,x509.ExtensionNotFound):
        return False,"UNTRUSTED_OR_INVALID_HISTORICAL_TSA_EVIDENCE"


def execution_permitted(*_args:Any,**_kwargs:Any)->bool:
    return False
