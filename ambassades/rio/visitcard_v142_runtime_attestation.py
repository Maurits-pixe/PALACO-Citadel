"""Verify a supplied implementation byte snapshot against independently pinned policy.

This is evidence verification, not proof of executing code identity. The caller
must obtain current pins and measured bytes through a trusted external mechanism.
"""
import hashlib
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
from visitcard_v126_consumption_highwater import _hex

DOMAIN=b"PALACO-RIO-V142-RUNTIME-ATTESTATION\x00"
SCOPE="RIO-VISITCARD-V14.2-RUNTIME-ATTESTATION"
MIN_VERSION=(14,1,0)
MAX_FILE_BYTES=2*1024*1024
MAX_TOTAL_BYTES=16*1024*1024
REQUIRED=("visitcard_v124_receipt_consumption.py",
          "visitcard_v128_atomic_highwater.py",
          "visitcard_v130_atomic_publication.py",
          "visitcard_v136_atomic_admission.py",
          "visitcard_v139_admission_marker.py",
          "visitcard_v140_marked_admission.py")

def version(value):
    if (type(value) is not list or len(value)!=3
        or any(type(v) is not int or not 0<=v<=65535 for v in value)):
        raise ValueError("invalid version")
    return tuple(value)

def manifest(files):
    if type(files) is not dict or set(files)!=set(REQUIRED):
        raise ValueError("invalid implementation coverage")
    result={}
    total=0
    for name in sorted(REQUIRED):
        data=files[name]
        if type(data) is not bytes or not 0<len(data)<=MAX_FILE_BYTES:
            raise ValueError("invalid implementation bytes")
        total+=len(data)
        if total>MAX_TOTAL_BYTES:
            raise ValueError("implementation budget exceeded")
        result[name]={"size":len(data),"sha256":hashlib.sha256(data).hexdigest()}
    return result

def subject(*,identity,marker_pin,runtime_version,release_sha256,files):
    if (not _hex(identity) or not _hex(marker_pin) or not _hex(release_sha256)
        or version(runtime_version)<MIN_VERSION):
        raise ValueError("invalid runtime subject")
    return {"version":1,"scope":SCOPE,"registry_identity":identity,
        "marker_sha256":marker_pin,"runtime_version":list(runtime_version),
        "release_sha256":release_sha256,"manifest":manifest(files),"go13":"HOLD"}

def verify_runtime(*,identity,marker_pin,runtime_version,release_sha256,files,
        minimum_version,expected_release_sha256,attestation,pinned_attestation_sha256,
        witness_keys):
    try:
        floor=version(minimum_version)
        if floor<MIN_VERSION or version(runtime_version)<floor:
            return False,"RUNTIME_VERSION_ROLLBACK"
        if not _hex(expected_release_sha256) or release_sha256!=expected_release_sha256:
            return False,"RUNTIME_RELEASE_PIN_MISMATCH"
        expected=subject(identity=identity,marker_pin=marker_pin,
            runtime_version=runtime_version,release_sha256=release_sha256,files=files)
        if (type(attestation) is not dict or set(attestation)!={"payload","signatures"}
            or _canonical(attestation["payload"])!=_canonical(expected)
            or _digest(attestation)!=pinned_attestation_sha256):
            return False,"RUNTIME_ATTESTATION_MISMATCH"
        if (type(witness_keys) is not dict or len(witness_keys)!=2
            or any(type(n) is not str or not 1<=len(n)<=128 or "\x00" in n
                   or type(k) is not bytes or len(k)!=32 for n,k in witness_keys.items())
            or len(set(witness_keys.values()))!=2
            or type(attestation["signatures"]) is not dict
            or set(attestation["signatures"])!=set(witness_keys)):
            return False,"RUNTIME_WITNESS_QUORUM_INVALID"
        for name,key in witness_keys.items():
            Ed25519PublicKey.from_public_bytes(key).verify(
                _sig(attestation["signatures"][name]),
                DOMAIN+name.encode()+b"\x00"+_canonical(expected))
        return True,"VERIFIED_RUNTIME_SNAPSHOT_INFORMATIONAL_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,
            RecursionError,InvalidSignature):
        return False,"INVALID_RUNTIME_ATTESTATION"

def execution_permitted(*args,**kwargs):
    return False
