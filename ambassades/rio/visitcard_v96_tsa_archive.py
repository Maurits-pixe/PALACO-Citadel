"""RIO v9.6 — independently pinned TSA long-term evidence archive.

A bounded, read-only, full-history archive of byte-exact RFC3161 requests,
responses, evidence, certificate chains and revocation material. Two distinct
Ed25519 custodians sign the Merkle archive checkpoint. v9.4 cryptographic
validation remains mandatory and is never replaced by archive signatures.

This is NOT a durable external storage or network transparency service.
GO-13 DRAFT/HOLD/DENY. No execution authority.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any, Mapping

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_v91_publication_log import merkle_root
from visitcard_v94_authenticated_gentime import verify_authenticated_rfc3161_gentime
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

DOMAIN=b"PALACO-RIO-V96-INDEPENDENT-TSA-ARCHIVE\x00"
SCOPE="RIO-VISITCARD-V9.6-INDEPENDENT-TSA-ARCHIVE"
ARTIFACT_NAMES=(
    "original_request_der",
    "timestamp_response_der",
    "exact_evidence_bytes",
    "tsa_root_certificate_pem",
    "tsa_signer_chain_pem",
    "v92_validated_crls_pem",
    "historical_signer_certificate_pem",
    "historical_issuer_certificate_pem",
    "historical_crl_pem",
)
MAX_ARTIFACT_BYTES=16*1024*1024
MAX_ARCHIVE_BYTES=24*1024*1024
MAX_HISTORY=4096
MAX_ATTESTATION_BYTES=8192
FIELDS={"version","scope","custodian_id","archive_size","archive_root_sha256",
        "predecessor_size","predecessor_root_sha256","manifest_sha256",
        "timestamp_reply_sha256","verified_gen_time","observed_at","go13"}


def _utc(value:Any)->datetime:
    if not isinstance(value,datetime) or value.tzinfo is None:
        raise ValueError("timezone-aware timestamp required")
    return value.astimezone(timezone.utc)


def archive_manifest(artifacts:Mapping[str,bytes], *,
                     verified_gen_time:str)->dict:
    """A stable binary-exact manifest; never embed archive plaintext in logs."""
    if (not isinstance(artifacts,Mapping) or
        set(artifacts)!=set(ARTIFACT_NAMES) or
        not isinstance(verified_gen_time,str) or
        not 1<=len(verified_gen_time)<=64):
        raise ValueError("invalid archive manifest")
    total=0
    records=[]
    for name in ARTIFACT_NAMES:
        body=artifacts[name]
        if (not isinstance(body,bytes) or not body
            or len(body)>MAX_ARTIFACT_BYTES):
            raise ValueError("invalid archived artifact")
        total+=len(body)
        if total>MAX_ARCHIVE_BYTES:
            raise ValueError("archive size cap exceeded")
        records.append({"name":name,"size":len(body),
                        "sha256":hashlib.sha256(body).hexdigest()})
    return {"version":1,"scope":SCOPE,"go13":"HOLD",
            "verified_gen_time":verified_gen_time,"artifacts":records}


def verify_independent_tsa_archive(*,
    v94_parameters:Mapping[str,Any],
    archived_artifacts:Mapping[str,bytes],
    independently_pinned_previous_manifests:list[dict],
    historical_manifests:list[dict],
    independently_pinned_previous_size:int,
    independently_pinned_previous_root_sha256:str,
    independently_pinned_archive_sha256:str,
    custodian_public_keys:Mapping[str,bytes],
    signed_archive_checkpoints:list[dict],
    independently_pinned_checkpoint_sha256:str,
    trusted_now:datetime,
)->tuple[bool,str]:
    """Fail closed on missing bytes, changed ancestry or forged custodians."""
    try:
        if (not isinstance(v94_parameters,Mapping)
            or not isinstance(independently_pinned_previous_manifests,list)
            or not isinstance(historical_manifests,list)
            or len(historical_manifests)>MAX_HISTORY
            or not isinstance(custodian_public_keys,Mapping)
            or len(custodian_public_keys)!=2
            or not isinstance(signed_archive_checkpoints,list)
            or len(signed_archive_checkpoints)!=2
            or type(independently_pinned_previous_size) is not int
            or not 0<=independently_pinned_previous_size<=MAX_HISTORY
            or any(not _hex(s) or s!=s.lower() for s in (
                independently_pinned_previous_root_sha256,
                independently_pinned_archive_sha256,
                independently_pinned_checkpoint_sha256))):
            return False,"INVALID_V96_CONFIGURATION"
        now=_utc(trusted_now)
        v93=v94_parameters["v93_parameters"]
        v92=v93["v92_parameters"]
        reference={
            "original_request_der":v92["original_request_der"],
            "timestamp_response_der":v92["tsa_reply_der"],
            "exact_evidence_bytes":v92["exact_evidence_bytes"],
            "tsa_root_certificate_pem":v92["tsa_root_certificate_pem"],
            "tsa_signer_chain_pem":v92["tsa_intermediate_and_signer_pem"],
            "v92_validated_crls_pem":v92["validated_crls_pem"],
            "historical_signer_certificate_pem":v93["tsa_signer_certificate_pem"],
            "historical_issuer_certificate_pem":v93["tsa_issuer_certificate_pem"],
            "historical_crl_pem":v93["historical_crl_pem"],
        }
        manifest=archive_manifest(archived_artifacts,
            verified_gen_time=v94_parameters[
                "independently_pinned_extracted_gen_time"])
        # Exact byte equality is critical: hashes alone supplied by the
        # producer must never substitute for the independently verified data.
        if (any(archived_artifacts[key]!=value
                for key,value in reference.items())
            or manifest["artifacts"][1]["sha256"]!=v92[
                "independently_pinned_reply_sha256"]
            or manifest["artifacts"][0]["sha256"]!=v92[
                "independently_pinned_request_sha256"]):
            return False,"TSA_ARCHIVE_SOURCE_BYTES_DIVERGENCE"
        if (_digest(manifest)!=independently_pinned_archive_sha256
            or not historical_manifests
            or historical_manifests[-1]!=manifest):
            return False,"ARCHIVE_MANIFEST_PIN_OR_HEAD_MISMATCH"
        if (len(independently_pinned_previous_manifests)!=
                independently_pinned_previous_size
            or len(historical_manifests)<independently_pinned_previous_size
            or merkle_root(independently_pinned_previous_manifests)!=
                independently_pinned_previous_root_sha256):
            return False,"ARCHIVE_PREVIOUS_ANCHOR_INVALID"
        if (historical_manifests[:independently_pinned_previous_size]!=
                independently_pinned_previous_manifests):
            return False,"TSA_ARCHIVE_HISTORY_ROLLBACK_OR_FORK"
        root=merkle_root(historical_manifests)
        names=list(custodian_public_keys)
        keys=list(custodian_public_keys.values())
        if (len(set(names))!=2 or len(set(keys))!=2
            or any(not isinstance(n,str) or not 1<=len(n)<=128
                   for n in names)
            or any(not isinstance(key,bytes) or len(key)!=32
                   for key in keys)):
            return False,"ARCHIVE_CUSTODIAN_ROOT_INVALID"
        # Separate archive custodians from upstream CRL custodians and
        # any Ed25519 TSA issuer/signer keys.
        upstream=v93["independent_archivists"]
        if (set(names)&set(upstream) or set(keys)&set(upstream.values())):
            return False,"ARCHIVE_CUSTODIAN_KEY_REUSE"
        for pem in (
            v92["tsa_root_certificate_pem"],
            v93["tsa_signer_certificate_pem"],
            v93["tsa_issuer_certificate_pem"],
        ):
            public=x509.load_pem_x509_certificate(pem).public_key()
            if isinstance(public,Ed25519PublicKey) and public.public_bytes(
                serialization.Encoding.Raw,serialization.PublicFormat.Raw) in keys:
                return False,"ARCHIVE_CUSTODIAN_TSA_KEY_REUSE"
        subject={
            "archive_size":len(historical_manifests),
            "archive_root_sha256":root,
            "predecessor_size":independently_pinned_previous_size,
            "predecessor_root_sha256":independently_pinned_previous_root_sha256,
            "manifest_sha256":independently_pinned_archive_sha256,
            "timestamp_reply_sha256":v92["independently_pinned_reply_sha256"],
            "verified_gen_time":manifest["verified_gen_time"],
        }
        if _digest({"attestations":signed_archive_checkpoints,
                    "root_sha256":root,"go13":"HOLD"})!=(
                        independently_pinned_checkpoint_sha256):
            return False,"ARCHIVE_CHECKPOINT_INDEPENDENT_PIN_MISMATCH"
        seen=set()
        stamp_list=[]
        for item in signed_archive_checkpoints:
            if (not isinstance(item,dict) or
                set(item)!={"payload","signature"}
                or not isinstance(item["payload"],dict)
                or set(item["payload"])!=FIELDS
                or len(_canonical(item))>MAX_ATTESTATION_BYTES):
                return False,"ARCHIVE_CHECKPOINT_MALFORMED"
            p=item["payload"]
            signer=p["custodian_id"]
            if signer not in custodian_public_keys or signer in seen:
                return False,"ARCHIVE_CHECKPOINT_CUSTODIAN_QUORUM_INVALID"
            if (type(p["version"]) is not int or p["version"]!=1
                or p["scope"]!=SCOPE or p["go13"]!="HOLD"
                or type(p["archive_size"]) is not int
                or type(p["predecessor_size"]) is not int
                or any(p.get(field)!=value for field,value in subject.items())):
                return False,"ARCHIVE_CHECKPOINT_SUBJECT_MISMATCH"
            Ed25519PublicKey.from_public_bytes(
                custodian_public_keys[signer]).verify(
                    _sig(item["signature"]),
                    DOMAIN+signer.encode()+b"\x00"+_canonical(p))
            stamp=_utc(datetime.fromisoformat(p["observed_at"]))
            if ((stamp-now).total_seconds()>30 or
                (now-stamp).total_seconds()>300):
                return False,"ARCHIVE_CHECKPOINT_TIME_INVALID"
            stamp_list.append(stamp)
            seen.add(signer)
        if (seen!=set(custodian_public_keys) or
            abs((stamp_list[0]-stamp_list[1]).total_seconds())>30):
            return False,"ARCHIVE_CHECKPOINT_SPLIT_VIEW"
        valid,reason=verify_authenticated_rfc3161_gentime(**v94_parameters)
        if not valid:
            return False,"V94_"+reason
        return True,"VERIFIED_TSA_ARCHIVE_INFORMATIONAL_GO13_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,
            InvalidSignature,RecursionError):
        return False,"UNTRUSTED_OR_INVALID_TSA_ARCHIVE"


def execution_permitted(*_args:Any,**_kwargs:Any)->bool:
    return False
