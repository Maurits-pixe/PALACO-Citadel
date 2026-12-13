"""RIO v9.7 — independently witnessed TSA archive checkpoint publication.

Replays a fully supplied, externally pinned append-only publication history.
Every archive checkpoint publication needs two independent Ed25519 witness
signatures over the SAME canonical subject. Conflicting signed views are
quarantined. This is offline proof verification, not a live publication log.

GO-13 DRAFT/HOLD/DENY. No merge, production authority or public deployment.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_v91_publication_log import merkle_root
from visitcard_v96_tsa_archive import verify_independent_tsa_archive
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

DOMAIN=b"PALACO-RIO-V97-ARCHIVE-PUBLICATION\x00"
SCOPE="RIO-VISITCARD-V9.7-ARCHIVE-PUBLICATION"
GENESIS=_digest({"scope":SCOPE,"sequence":0,"go13":"HOLD"})
MAX_PUBLICATIONS=4096
MAX_BYTES=16384
FIELDS={"version","scope","sequence","previous_publication_sha256",
        "archive_root_sha256","archive_size","archive_checkpoint_sha256",
        "archive_manifest_sha256","observed_at","go13"}


def _utc(value:Any)->datetime:
    if not isinstance(value,str) or len(value)>64:
        raise ValueError("invalid observed time")
    stamp=datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError("naive observed time")
    return stamp.astimezone(timezone.utc)


def _signed_publication(
    event:Any, keys:Mapping[str,bytes], *,
    quorum:bool, expected_sequence:int, previous:str,
    now:datetime,
)->dict:
    if (not isinstance(event,dict)
        or set(event)!={"payload","signatures"}
        or not isinstance(event["payload"],dict)
        or set(event["payload"])!=FIELDS
        or not isinstance(event["signatures"],dict)
        or len(_canonical(event))>MAX_BYTES):
        raise ValueError("invalid publication record")
    p=event["payload"]
    if (type(p["version"]) is not int or p["version"]!=1
        or p["scope"]!=SCOPE or p["go13"]!="HOLD"
        or type(p["sequence"]) is not int or p["sequence"]!=expected_sequence
        or p["previous_publication_sha256"]!=previous
        or type(p["archive_size"]) is not int
        or not 1<=p["archive_size"]<=MAX_PUBLICATIONS
        or any(not _hex(p[k]) or p[k]!=p[k].lower()
            for k in ("archive_root_sha256","archive_checkpoint_sha256",
                      "archive_manifest_sha256"))):
        raise ValueError("invalid publication subject")
    stamp=_utc(p["observed_at"])
    if (stamp-now).total_seconds()>30:
        raise ValueError("future publication")
    if quorum and set(event["signatures"])!=set(keys):
        raise ValueError("publication witness quorum incomplete")
    if not quorum and not 1<=len(event["signatures"])<=len(keys):
        raise ValueError("invalid conflict witness set")
    for identity,signature in event["signatures"].items():
        if identity not in keys:
            raise ValueError("unknown archive publication witness")
        Ed25519PublicKey.from_public_bytes(keys[identity]).verify(
            _sig(signature),
            DOMAIN+identity.encode()+b"\x00"+_canonical(p))
    return p


def verify_archive_checkpoint_publication(*,
    v96_parameters:Mapping[str,Any],
    independently_pinned_previous_publications:list[dict],
    publication_history:list[dict],
    independently_pinned_previous_sequence:int,
    independently_pinned_previous_root_sha256:str,
    independently_pinned_publication_root_sha256:str,
    independently_pinned_publication_history_sha256:str,
    publication_witness_keys:Mapping[str,bytes],
    witnessed_conflicting_views:list[dict],
    trusted_now:datetime,
)->tuple[bool,str]:
    """Fail closed on forks, old heads, conflicting witness signatures."""
    try:
        if (not isinstance(v96_parameters,Mapping)
            or not isinstance(independently_pinned_previous_publications,list)
            or not isinstance(publication_history,list)
            or not isinstance(witnessed_conflicting_views,list)
            or len(publication_history)>MAX_PUBLICATIONS
            or not isinstance(publication_witness_keys,Mapping)
            or len(publication_witness_keys)!=2
            or type(independently_pinned_previous_sequence) is not int
            or not 0<=independently_pinned_previous_sequence<=MAX_PUBLICATIONS
            or not isinstance(trusted_now,datetime)
            or trusted_now.tzinfo is None
            or any(not _hex(item) or item!=item.lower() for item in (
                independently_pinned_previous_root_sha256,
                independently_pinned_publication_root_sha256,
                independently_pinned_publication_history_sha256))):
            return False,"INVALID_V97_CONFIGURATION"
        now=trusted_now.astimezone(timezone.utc)
        identities=list(publication_witness_keys)
        keys=list(publication_witness_keys.values())
        custodians=v96_parameters["custodian_public_keys"]
        upstream=v96_parameters["v94_parameters"]["v93_parameters"][
            "independent_archivists"]
        if (len(set(identities))!=2 or len(set(keys))!=2
            or set(identities)&(set(custodians)|set(upstream))
            or set(keys)&(set(custodians.values())|set(upstream.values()))
            or any(not isinstance(n,str) or not 1<=len(n)<=128
                   for n in identities)
            or any(not isinstance(k,bytes) or len(k)!=32
                   for k in keys)):
            return False,"PUBLICATION_WITNESS_INDEPENDENCE_INVALID"
        if (len(independently_pinned_previous_publications)!=
                independently_pinned_previous_sequence
            or len(publication_history)<=independently_pinned_previous_sequence
            or merkle_root(independently_pinned_previous_publications)!=
                independently_pinned_previous_root_sha256):
            return False,"PUBLICATION_HIGH_WATER_ANCHOR_INVALID"
        if publication_history[:independently_pinned_previous_sequence]!=(
                independently_pinned_previous_publications):
            return False,"PUBLICATION_HISTORY_FORK_OR_ROLLBACK"
        root=merkle_root(publication_history)
        if (root!=independently_pinned_publication_root_sha256
            or _digest(publication_history)!=
                independently_pinned_publication_history_sha256):
            return False,"INDEPENDENT_PUBLICATION_HEAD_MISMATCH"

        previous=GENESIS
        last_time=None
        for seq,event in enumerate(publication_history,1):
            p=_signed_publication(event,publication_witness_keys,
                quorum=True,expected_sequence=seq,
                previous=previous,now=now)
            observed=_utc(p["observed_at"])
            if last_time is not None and observed<last_time:
                return False,"PUBLICATION_TIME_ROLLBACK"
            previous=_digest(event)
            last_time=observed

        baseline,reason=verify_independent_tsa_archive(**v96_parameters)
        if not baseline:
            return False,"V96_"+reason

        current=publication_history[-1]["payload"]
        archive_root=merkle_root(v96_parameters["historical_manifests"])
        if (current["archive_root_sha256"]!=archive_root
            or current["archive_size"]!=len(v96_parameters[
                "historical_manifests"])
            or current["archive_checkpoint_sha256"]!=v96_parameters[
                "independently_pinned_checkpoint_sha256"]
            or current["archive_manifest_sha256"]!=v96_parameters[
                "independently_pinned_archive_sha256"]):
            return False,"PUBLICATION_ARCHIVE_BINDING_INVALID"

        if len(witnessed_conflicting_views)>MAX_PUBLICATIONS:
            return False,"EXCESSIVE_CONFLICT_EVIDENCE"
        for conflict in witnessed_conflicting_views:
            if not isinstance(conflict,dict) or not isinstance(
                conflict.get("payload"),dict):
                return False,"CONFLICT_EVIDENCE_MALFORMED"
            seq=conflict["payload"].get("sequence")
            if type(seq) is not int or not 1<=seq<=len(publication_history):
                return False,"CONFLICT_EPOCH_UNKNOWN"
            canonical=publication_history[seq-1]["payload"]
            _signed_publication(conflict,publication_witness_keys,
                quorum=False,expected_sequence=seq,
                previous=canonical["previous_publication_sha256"],now=now)
            if conflict["payload"]!=canonical:
                return False,"QUARANTINED_SIGNED_SPLIT_VIEW"
        return True,"VERIFIED_ARCHIVE_PUBLICATION_INFORMATIONAL_GO13_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,
            InvalidSignature,RecursionError):
        return False,"UNTRUSTED_OR_INVALID_ARCHIVE_PUBLICATION"


def execution_permitted(*_args:Any,**_kwargs:Any)->bool:
    return False
