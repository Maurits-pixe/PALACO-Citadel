"""RIO v9.4 verified RFC3161 genTime and CMS signer-certificate binding.

After v9.2 performs TWO crypto checks (original query nonce and exact data)
extract a signed timestamp-token with OpenSSL, independently verify its CMS
signature, and require the extracted CMS signer certificate to match the
v9.3 pinned TSA signer DER fingerprint. Derive time from OpenSSL's decoded
TimeStampResp, then pass that time into v9.3 historical certificate checks.

All external OpenSSL results are bounded and fail closed. No token, no
authority. GO-13 DRAFT/HOLD/DENY. No remote network access.
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
from typing import Any, Mapping

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from visitcard_v92_rfc3161 import verify_rfc3161_offline
from visitcard_v93_historical_tsa import verify_historical_tsa_certificates
from visitcard_release_review import _hex

MAX_OUTPUT=2*1024*1024
TIMEOUT=15
TIME_LABEL=re.compile(
    r"(?m)^[ \t]*Time stamp:[ \t]*([^\r\n]+?)[ \t]*$"
)
TIME_FORMATS=(
    "%b %d %H:%M:%S %Y GMT",  # OpenSSL 3.x actual ts -reply -text
    "%b %d %H:%M:%S.%f %Y GMT",
    "%b %d, %Y %H:%M:%S GMT",  # alternate formatter
    "%b %d, %Y %H:%M:%S.%f GMT",
)


def _run(args:list[str], *,timeout:int=TIMEOUT)->tuple[bool,bytes]:
    completed=subprocess.run(args,stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=False,
        timeout=timeout)
    if completed.returncode!=0 or len(completed.stdout)>MAX_OUTPUT:
        return False,b""
    return True,completed.stdout


def _time_from_verified_response(output:bytes)->datetime:
    if not isinstance(output,bytes) or len(output)>MAX_OUTPUT:
        raise ValueError("untrusted response text")
    text=output.decode("ascii")
    found=TIME_LABEL.findall(text)
    if len(found)!=1:
        raise ValueError("missing or duplicate time stamp")
    observed=found[0].strip()
    for fmt in TIME_FORMATS:
        try:
            return datetime.strptime(observed,fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    raise ValueError("unrecognized UTC genTime formatting")


def _extract_and_verify(*, executable:str, reply:bytes,
                        expected_signer_sha256:str)->tuple[bool,str,datetime|None]:
    """Decode verified TSTInfo and separately authenticate its CMS signer."""
    with tempfile.TemporaryDirectory(prefix="rio_v94_") as folder:
        root=Path(folder)
        response=root/"reply.der"
        token=root/"token.der"
        extracted=root/"signer.pem"
        content=root/"tst-info.der"
        response.write_bytes(reply)
        response.chmod(0o600)
        # Extract cryptographic token from the supplied TimeStampResp.
        ok,_=_run([executable,"ts","-reply","-in",str(response),
                   "-token_out","-out",str(token)])
        if not ok or not token.is_file() or not 0<token.stat().st_size<=MAX_OUTPUT:
            return False,"RFC3161_TOKEN_EXTRACTION_INVALID",None
        # Independently verify CMS signature and extract the *actual* signer.
        # -noverify disables this pass's chain validation ONLY; v9.2 already
        # separately validates the same original RFC3161 reply against
        # pinned root, chain, original request nonce and exact evidence.
        ok,_=_run([executable,"cms","-verify","-binary","-inform","DER",
                   "-in",str(token),"-noverify","-signer",str(extracted),
                   "-out",str(content)])
        if not ok or not extracted.is_file():
            return False,"CMS_SIGNER_SIGNATURE_INVALID",None
        signer_bytes=extracted.read_bytes()
        if len(signer_bytes)>MAX_OUTPUT or signer_bytes.count(
                b"-----BEGIN CERTIFICATE-----")!=1:
            return False,"CMS_SIGNER_CERTIFICATE_AMBIGUOUS",None
        signer=x509.load_pem_x509_certificate(signer_bytes)
        signer_sha=hashlib.sha256(signer.public_bytes(
            serialization.Encoding.DER)).hexdigest()
        if signer_sha!=expected_signer_sha256:
            return False,"CMS_SIGNER_IDENTITY_MISMATCH",None
        # The text is a presentation of authenticated TimeStampResp bytes,
        # NOT a separately supplied caller-controlled timestamp.
        ok,details=_run([executable,"ts","-reply","-in",str(response),"-text"])
        if not ok:
            return False,"RFC3161_SIGNED_TIME_DECODE_FAILED",None
        observed=_time_from_verified_response(details)
        return True,"CMS_SIGNER_AND_GENTIME_BOUND_GO13_HOLD",observed


def verify_authenticated_rfc3161_gentime(*,
    v93_parameters:Mapping[str,Any],
    independently_pinned_extracted_gen_time:str,
    openssl_executable:str|None=None,
)->tuple[bool,str]:
    """Require the v9.2 and v9.3 verification chains on the SAME reply."""
    try:
        if (not isinstance(v93_parameters,Mapping)
            or not isinstance(independently_pinned_extracted_gen_time,str)
            or len(independently_pinned_extracted_gen_time)>64):
            return False,"INVALID_V94_CONFIGURATION"
        v92=v93_parameters["v92_parameters"]
        ok,reason=verify_rfc3161_offline(**v92)
        if not ok:
            return False,"V92_"+reason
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
        ok,reason,derived=_extract_and_verify(
            executable=executable,reply=v92["tsa_reply_der"],
            expected_signer_sha256=v93_parameters[
                "pinned_signer_certificate_sha256"])
        if not ok or derived is None:
            return False,reason
        if derived.isoformat()!=independently_pinned_extracted_gen_time:
            return False,"EXTRACTED_GENTIME_EXTERNAL_PIN_MISMATCH"
        provided=v93_parameters["claimed_gen_time"]
        if (not isinstance(provided,datetime) or provided.tzinfo is None
            or provided.astimezone(timezone.utc)!=derived):
            return False,"RFC3161_GENTIME_HISTORICAL_CLAIM_MISMATCH"
        v93=dict(v93_parameters)
        v93["claimed_gen_time"]=derived
        ok,reason=verify_historical_tsa_certificates(**v93)
        if not ok:
            return False,"V93_"+reason
        return True,"VERIFIED_AUTHENTICATED_GENTIME_INFORMATIONAL_GO13_HOLD"
    except (OSError,ValueError,TypeError,KeyError,AttributeError,
            OverflowError,UnicodeDecodeError,subprocess.TimeoutExpired,
            subprocess.SubprocessError):
        return False,"UNTRUSTED_OR_INVALID_RFC3161_GENTIME"


def execution_permitted(*_args:Any,**_kwargs:Any)->bool:
    return False
