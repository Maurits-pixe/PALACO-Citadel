"""RIO v9.8 — offline cross-checkpoint witness gossip and equivocation gate.

Compare signed, independently pinned checkpoint observations across history,
detect withheld epochs, witness regression, split-view and equivocation.
Full proof replay delegates to the original v9.7 archive publication verifier.
GO-13 DRAFT/HOLD/DENY. No remote gossip network is claimed.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_v91_publication_log import merkle_root
from visitcard_v97_checkpoint_publication import verify_archive_checkpoint_publication
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

DOMAIN=b"PALACO-RIO-V98-INDEPENDENT-WITNESS-GOSSIP\x00"
SCOPE="RIO-VISITCARD-V9.8-INDEPENDENT-WITNESS-GOSSIP"
MAX_EPOCHS=4096
MAX_BYTES=16384
FIELDS={"version","scope","witness_id","sequence","publication_sha256",
        "publication_root_sha256","previous_observation_sha256",
        "observed_at","go13"}
GENESIS=_digest({"scope":SCOPE,"sequence":0,"go13":"HOLD"})


def _utc(text:Any)->datetime:
    if not isinstance(text,str) or len(text)>64:
        raise ValueError("invalid observed time")
    stamp=datetime.fromisoformat(text)
    if stamp.tzinfo is None:
        raise ValueError("naive observed time")
    return stamp.astimezone(timezone.utc)


def _signed(item:Any,*,witness:str,key:bytes)->dict:
    if (not isinstance(item,dict) or set(item)!={"payload","signature"}
        or not isinstance(item["payload"],dict)
        or set(item["payload"])!=FIELDS
        or len(_canonical(item))>MAX_BYTES):
        raise ValueError("invalid gossip observation")
    p=item["payload"]
    if (type(p["version"]) is not int or p["version"]!=1
        or p["scope"]!=SCOPE or p["go13"]!="HOLD"
        or p["witness_id"]!=witness
        or type(p["sequence"]) is not int
        or not 1<=p["sequence"]<=MAX_EPOCHS
        or any(not _hex(p[k]) or p[k]!=p[k].lower()
            for k in ("publication_sha256","publication_root_sha256",
                      "previous_observation_sha256"))):
        raise ValueError("invalid gossip subject")
    Ed25519PublicKey.from_public_bytes(key).verify(
        _sig(item["signature"]),
        DOMAIN+witness.encode()+b"\x00"+_canonical(p))
    return p


def verify_independent_witness_gossip(*,
    v97_parameters:Mapping[str,Any],
    independent_gossip_witnesses:Mapping[str,bytes],
    witnessed_histories:Mapping[str,list[dict]],
    independently_pinned_previous_histories:Mapping[str,list[dict]],
    independently_pinned_previous_heads:Mapping[str,str],
    independently_pinned_gossip_history_sha256:str,
    independently_pinned_gossip_root_sha256:str,
    conflicting_observations:list[dict],
    trusted_now:datetime,
)->tuple[bool,str]:
    """Accept only two complete same-view append-only signed witness histories."""
    try:
        if (not isinstance(v97_parameters,Mapping)
            or not isinstance(independent_gossip_witnesses,Mapping)
            or len(independent_gossip_witnesses)!=2
            or not isinstance(witnessed_histories,Mapping)
            or not isinstance(independently_pinned_previous_histories,Mapping)
            or not isinstance(independently_pinned_previous_heads,Mapping)
            or not isinstance(conflicting_observations,list)
            or len(conflicting_observations)>MAX_EPOCHS
            or not isinstance(trusted_now,datetime)
            or trusted_now.tzinfo is None
            or any(not _hex(s) or s!=s.lower() for s in (
                independently_pinned_gossip_history_sha256,
                independently_pinned_gossip_root_sha256))):
            return False,"INVALID_V98_CONFIGURATION"
        now=trusted_now.astimezone(timezone.utc)
        identities=list(independent_gossip_witnesses)
        keys=list(independent_gossip_witnesses.values())
        pub=v97_parameters["publication_witness_keys"]
        archive=v97_parameters["v96_parameters"]["custodian_public_keys"]
        if (len(set(identities))!=2 or len(set(keys))!=2
            or set(identities)&(set(pub)|set(archive))
            or set(keys)&(set(pub.values())|set(archive.values()))
            or any(not isinstance(n,str) or not 1<=len(n)<=128
                   for n in identities)
            or any(not isinstance(key,bytes) or len(key)!=32
                   for key in keys)):
            return False,"GOSSIP_WITNESS_INDEPENDENCE_INVALID"
        if (set(witnessed_histories)!=set(identities)
            or set(independently_pinned_previous_histories)!=set(identities)
            or set(independently_pinned_previous_heads)!=set(identities)):
            return False,"GOSSIP_WITNESS_HISTORY_INCOMPLETE"
        published=v97_parameters["publication_history"]
        if (not isinstance(published,list) or not published
            or len(published)>MAX_EPOCHS):
            return False,"GOSSIP_PUBLICATION_HISTORY_INVALID"
        canonical_root=merkle_root(published)
        for witness in identities:
            history=witnessed_histories[witness]
            previous=independently_pinned_previous_histories[witness]
            anchor=independently_pinned_previous_heads[witness]
            if (not isinstance(history,list) or not isinstance(previous,list)
                or not 0<=len(previous)<=len(history)<=MAX_EPOCHS
                or len(history)!=len(published)
                or not _hex(anchor) or anchor!=anchor.lower()
                or _digest(previous)!=anchor):
                return False,"GOSSIP_HIGH_WATER_ANCHOR_INVALID"
            if history[:len(previous)]!=previous:
                return False,"GOSSIP_HISTORY_FORK_OR_ROLLBACK"
            prev=GENESIS
            previous_time=None
            for index,item in enumerate(history):
                p=_signed(item,witness=witness,
                          key=independent_gossip_witnesses[witness])
                time=_utc(p["observed_at"])
                if ((time-now).total_seconds()>30 or
                    (previous_time is not None and time<previous_time)):
                    return False,"GOSSIP_OBSERVATION_TIME_INVALID"
                if (p["sequence"]!=index+1
                    or p["previous_observation_sha256"]!=prev):
                    return False,"GOSSIP_OBSERVATION_CHAIN_INVALID"
                if (p["publication_sha256"]!=_digest(published[index])
                    or p["publication_root_sha256"]!=
                        merkle_root(published[:index+1])):
                    return False,"QUARANTINED_CROSS_CHECKPOINT_EQUIVOCATION"
                prev=_digest(item)
                previous_time=time

        canonical=[witnessed_histories[name] for name in sorted(identities)]
        if (_digest(canonical)!=independently_pinned_gossip_history_sha256
            or merkle_root(canonical)!=independently_pinned_gossip_root_sha256):
            return False,"INDEPENDENT_GOSSIP_HEAD_MISMATCH"
        for conflict in conflicting_observations:
            if (not isinstance(conflict,dict) or not isinstance(
                conflict.get("payload"),dict)):
                return False,"MALFORMED_GOSSIP_CONFLICT"
            witness=conflict["payload"].get("witness_id")
            if witness not in independent_gossip_witnesses:
                return False,"UNKNOWN_GOSSIP_CONFLICT_WITNESS"
            p=_signed(conflict,witness=witness,
                      key=independent_gossip_witnesses[witness])
            seq=p["sequence"]
            if seq>len(published):
                return False,"UNKNOWN_GOSSIP_CONFLICT_EPOCH"
            matching=witnessed_histories[witness][seq-1]["payload"]
            if p!=matching:
                return False,"QUARANTINED_CROSS_CHECKPOINT_EQUIVOCATION"
        baseline,reason=verify_archive_checkpoint_publication(**v97_parameters)
        if not baseline:
            return False,"V97_"+reason
        if canonical_root!=v97_parameters["independently_pinned_publication_root_sha256"]:
            return False,"GOSSIP_PUBLICATION_ROOT_MISMATCH"
        return True,"VERIFIED_INDEPENDENT_GOSSIP_INFORMATIONAL_GO13_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,
            InvalidSignature,RecursionError):
        return False,"UNTRUSTED_OR_INVALID_WITNESS_GOSSIP"


def execution_permitted(*_args:Any,**_kwargs:Any)->bool:
    return False
