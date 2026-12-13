"""RIO v9.1 externally anchored append-only publication-log snapshots.

Full-history consistency is verified by exact prefix replay and RFC6962-style
domain-separated Merkle hashing, with two disjoint Ed25519 checkpoint
witnesses. This is NOT a deployed transparency service or a certified
RFC 3161 time-stamp verifier. Any claimed RFC 3161 token fails closed until
a trusted TSA validation boundary exists. GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v73_auditor_succession import _sig
from visitcard_v72_notary import _time
from visitcard_v74_trusted_time import _digest
from visitcard_v90_publication_time import verify_independent_publication_and_time
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

DOMAIN=b"PALACO-RIO-V91-PUBLICATION-LOG-CHECKPOINT\x00"
SCOPE="RIO-VISITCARD-V9.1-PUBLICATION-LOG"
MAX_LEAVES=4096
MAX_CHECKPOINT_BYTES=16384
FIELDS={"version","scope","signer_id","tree_size","tree_root_sha256",
        "predecessor_size","predecessor_root_sha256",
        "publication_sha256","time_evidence_sha256","observed_at","go13"}
EMPTY_ROOT=hashlib.sha256(b"").hexdigest()


def merkle_root(leaves: list[Any]) -> str:
    """RFC6962-style SHA256(0x00||leaf), SHA256(0x01||left||right).

    Recompute from complete leaves: unlike a compact CT inclusion or
    consistency proof, this requires the entire independently obtained log.
    """
    if not isinstance(leaves,list) or len(leaves)>MAX_LEAVES:
        raise ValueError("invalid log length")
    hashes=[hashlib.sha256(b"\x00"+_canonical(leaf)).digest() for leaf in leaves]
    if not hashes:
        return EMPTY_ROOT

    def fold(items: list[bytes]) -> bytes:
        if len(items)==1:
            return items[0]
        split=1 << ((len(items)-1).bit_length()-1)
        return hashlib.sha256(
            b"\x01"+fold(items[:split])+fold(items[split:])).digest()
    return fold(hashes).hex()


def verify_publication_log_checkpoint(*,
    v90_parameters: Mapping[str,Any],
    independently_pinned_previous_leaves: list[Any],
    published_leaves: list[Any],
    independently_pinned_previous_size: int,
    independently_pinned_previous_root_sha256: str,
    checkpoint_witness_keys: Mapping[str,bytes],
    checkpoint_attestations: list[dict],
    independently_pinned_checkpoint_sha256: str,
    trusted_now: datetime,
    rfc3161_token: bytes | None = None,
) -> tuple[bool,str]:
    """Accept only full-history consistency; never claim certified time."""
    try:
        if (not isinstance(v90_parameters,Mapping)
            or not isinstance(independently_pinned_previous_leaves,list)
            or not isinstance(published_leaves,list)
            or not isinstance(checkpoint_witness_keys,Mapping)
            or len(checkpoint_witness_keys)!=2
            or not isinstance(checkpoint_attestations,list)
            or len(checkpoint_attestations)!=2
            or not isinstance(trusted_now,datetime)
            or trusted_now.tzinfo is None
            or type(independently_pinned_previous_size) is not int
            or not 0<=independently_pinned_previous_size<=MAX_LEAVES
            or not _hex(independently_pinned_previous_root_sha256)
            or not _hex(independently_pinned_checkpoint_sha256)):
            return False,"INVALID_V91_CONFIGURATION"
        if rfc3161_token is not None:
            return False,"RFC3161_EXTERNAL_CRYPTOGRAPHIC_VERIFICATION_REQUIRED"
        if (len(independently_pinned_previous_leaves)!=
                independently_pinned_previous_size
            or len(published_leaves)>MAX_LEAVES
            or len(published_leaves)<independently_pinned_previous_size
            or merkle_root(independently_pinned_previous_leaves)!=
                independently_pinned_previous_root_sha256):
            return False,"UNTRUSTED_PREVIOUS_LOG_ANCHOR"
        if (published_leaves[:independently_pinned_previous_size]
                != independently_pinned_previous_leaves):
            return False,"PUBLICATION_LOG_FORK_OR_ROLLBACK"

        v89=v90_parameters["v89_parameters"]
        v88=v89["v88_parameters"]
        v87=v88["v87_parameters"]
        v86=v87["v86_parameters"]
        v85=v86["v85_parameters"]
        v82=v85["v82_parameters"]
        reserved_names=(set(v82["sender_keys"])|
            set(v82["recipient_keys"])|
            set(v88["independent_observers"])|
            set(v89["independent_time_witnesses"])|
            set(v90_parameters["publication_witnesses"])|
            set(v90_parameters["time_authorities"])|
            {v85["issuer_id"],v86["transport_witness_id"],
             v87["independently_pinned_initial_witness_id"],
             v89["revocation_authority_id"]})
        reserved_keys=(set(v82["sender_keys"].values())|
            set(v82["recipient_keys"].values())|
            set(v88["independent_observers"].values())|
            set(v89["independent_time_witnesses"].values())|
            set(v90_parameters["publication_witnesses"].values())|
            set(v90_parameters["time_authorities"].values())|
            {v85["issuer_public_key"],v86["transport_witness_public_key"],
             v87["independently_pinned_initial_public_key"],
             v89["revocation_authority_public_key"]})
        for item in v87["succession_events"]:
            p=item["payload"]
            reserved_names.update([p["old_witness_id"],p["new_witness_id"]])
            reserved_keys.update([bytes.fromhex(p["old_public_key_hex"]),
                                  bytes.fromhex(p["new_public_key_hex"])])
        ids=list(checkpoint_witness_keys)
        keys=list(checkpoint_witness_keys.values())
        if (len(set(ids))!=2 or len(set(keys))!=2
            or any(not isinstance(n,str) or not 1<=len(n)<=128
                   or n in reserved_names for n in ids)
            or any(not isinstance(k,bytes) or len(k)!=32
                   or k in reserved_keys for k in keys)):
            return False,"LOG_WITNESS_INDEPENDENCE_INVALID"

        baseline,reason=verify_independent_publication_and_time(**v90_parameters)
        if not baseline:
            return False,"V90_"+reason
        expected=v90_parameters["root_publication_receipts"]
        if published_leaves!=expected:
            return False,"PUBLICATION_LOG_CONTENT_DIVERGENCE"
        subject={
            "tree_size":len(published_leaves),
            "tree_root_sha256":merkle_root(published_leaves),
            "predecessor_size":independently_pinned_previous_size,
            "predecessor_root_sha256":independently_pinned_previous_root_sha256,
            "publication_sha256":_digest(expected),
            "time_evidence_sha256":v90_parameters[
                "independently_pinned_time_attestations_sha256"],
        }
        if _digest({
            "checkpoint_attestations":checkpoint_attestations,
            "tree_root_sha256":subject["tree_root_sha256"],
            "go13":"HOLD",
        })!=independently_pinned_checkpoint_sha256:
            return False,"INDEPENDENT_LOG_CHECKPOINT_PIN_MISMATCH"
        witnessed=set()
        stamp_list=[]
        for item in checkpoint_attestations:
            if not isinstance(item,dict) or not isinstance(item.get("payload"),dict):
                return False,"LOG_CHECKPOINT_MALFORMED"
            signer=item["payload"].get("signer_id")
            if signer not in checkpoint_witness_keys or signer in witnessed:
                return False,"LOG_CHECKPOINT_QUORUM_INVALID"
            if (set(item)!={"payload","signature"}
                or set(item["payload"])!=FIELDS
                or len(_canonical(item))>MAX_CHECKPOINT_BYTES):
                return False,"LOG_CHECKPOINT_SHAPE_INVALID"
            p=item["payload"]
            if (type(p["version"]) is not int or p["version"]!=1
                or p["scope"]!=SCOPE or p["signer_id"]!=signer
                or p["go13"]!="HOLD"
                or type(p["tree_size"]) is not int
                or type(p["predecessor_size"]) is not int
                or any(p.get(field)!=value for field,value in subject.items())):
                return False,"LOG_CHECKPOINT_SUBJECT_MISMATCH"
            Ed25519PublicKey.from_public_bytes(
                checkpoint_witness_keys[signer]).verify(
                    _sig(item["signature"]),
                    DOMAIN+signer.encode()+b"\x00"+_canonical(p))
            stamp=_time(p["observed_at"])
            if ((stamp-trusted_now).total_seconds()>30 or
                (trusted_now-stamp).total_seconds()>300):
                return False,"LOG_CHECKPOINT_TIME_INVALID"
            stamp_list.append(stamp)
            witnessed.add(signer)
        if (witnessed!=set(checkpoint_witness_keys)
            or abs((stamp_list[0]-stamp_list[1]).total_seconds())>30):
            return False,"LOG_CHECKPOINT_SPLIT_VIEW"
        return True,"VERIFIED_FULL_HISTORY_LOG_INFORMATIONAL_GO13_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,
            InvalidSignature,RecursionError):
        return False,"UNTRUSTED_OR_INVALID_PUBLICATION_LOG"


def execution_permitted(*_args:Any,**_kwargs:Any)->bool:
    return False
