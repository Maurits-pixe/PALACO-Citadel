"""RIO v9.0 independently signed time and revocation-root publication proofs.

Verify separate dual-publication receipts for EVERY v8.9 revocation root and
two independently signed timing attestations per historical transition.
Verification of signatures is NOT RFC 3161 validation or proof of genuine
remote publication. GO-13 remains DRAFT/HOLD/DENY.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v73_auditor_succession import _sig
from visitcard_v72_notary import _time
from visitcard_v74_trusted_time import _digest
from visitcard_v89_revocation_lineage import verify_authenticated_revocation_lineage
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

PUB_DOMAIN=b"PALACO-RIO-V90-REVOCATION-PUBLICATION\x00"
TIME_DOMAIN=b"PALACO-RIO-V90-INDEPENDENT-TIME-AUTHORITY\x00"
PUB_SCOPE="RIO-VISITCARD-V9.0-ROOT-PUBLICATION"
TIME_SCOPE="RIO-VISITCARD-V9.0-TIME-AUTHORITY"
PUB_FIELDS={"version","scope","signer_id","root_sequence","root_sha256",
            "previous_root_sha256","revocations_sha256","published_at","go13"}
TIME_FIELDS={"version","scope","signer_id","transition_sequence",
             "transition_sha256","v89_time_evidence_sha256",
             "attested_at","go13"}
MAX_ITEMS=4096
MAX_BYTES=16384
MAX_TIME_DRIFT=30


def _check(item:Any,*,key:bytes,name:str,domain:bytes,
           scope:str,fields:set[str])->dict:
    if (not isinstance(item,dict) or set(item)!={"payload","signature"}
        or not isinstance(item["payload"],dict)
        or set(item["payload"])!=fields
        or not isinstance(key,bytes) or len(key)!=32
        or not isinstance(name,str) or not 1<=len(name)<=128
        or len(_canonical(item))>MAX_BYTES):
        raise ValueError("invalid signed evidence")
    p=item["payload"]
    if (type(p["version"]) is not int or p["version"]!=1
        or p["scope"]!=scope or p["go13"]!="HOLD"
        or p["signer_id"]!=name):
        raise ValueError("invalid signed subject")
    Ed25519PublicKey.from_public_bytes(key).verify(
        _sig(item["signature"]),
        domain+name.encode()+b"\x00"+_canonical(p))
    return p


def verify_independent_publication_and_time(*,
    v89_parameters:Mapping[str,Any],
    publication_witnesses:Mapping[str,bytes],
    root_publication_receipts:list[list[dict]],
    independently_pinned_publications_sha256:str,
    time_authorities:Mapping[str,bytes],
    transition_time_attestations:list[list[dict]],
    independently_pinned_time_attestations_sha256:str,
    trusted_now:datetime,
)->tuple[bool,str]:
    """Fail closed unless every signed root and transition is independently witnessed."""
    try:
        if (not isinstance(v89_parameters,Mapping)
            or not isinstance(publication_witnesses,Mapping)
            or not isinstance(time_authorities,Mapping)
            or len(publication_witnesses)!=2 or len(time_authorities)!=2
            or not isinstance(root_publication_receipts,list)
            or not isinstance(transition_time_attestations,list)
            or not isinstance(trusted_now,datetime)
            or trusted_now.tzinfo is None
            or not _hex(independently_pinned_publications_sha256)
            or not _hex(independently_pinned_time_attestations_sha256)):
            return False,"INVALID_V90_CONFIGURATION"
        v88=v89_parameters["v88_parameters"]
        v87=v88["v87_parameters"]
        roots=v89_parameters["signed_revocation_roots"]
        transitions=v87["succession_events"]
        if (not isinstance(roots,list) or not 1<=len(roots)<=MAX_ITEMS
            or not isinstance(transitions,list) or len(transitions)>MAX_ITEMS
            or len(root_publication_receipts)!=len(roots)
            or len(transition_time_attestations)!=len(transitions)):
            return False,"HISTORICAL_PUBLICATION_COVERAGE_INCOMPLETE"

        v86=v87["v86_parameters"]
        v85=v86["v85_parameters"]
        v82=v85["v82_parameters"]
        reserved_names=(set(v82["sender_keys"])|
            set(v82["recipient_keys"])|
            set(v88["independent_observers"])|
            set(v89_parameters["independent_time_witnesses"])|
            {v85["issuer_id"],v86["transport_witness_id"],
             v87["independently_pinned_initial_witness_id"],
             v89_parameters["revocation_authority_id"]})
        reserved_keys=(set(v82["sender_keys"].values())|
            set(v82["recipient_keys"].values())|
            set(v88["independent_observers"].values())|
            set(v89_parameters["independent_time_witnesses"].values())|
            {v85["issuer_public_key"],v86["transport_witness_public_key"],
             v87["independently_pinned_initial_public_key"],
             v89_parameters["revocation_authority_public_key"]})
        for item in transitions:
            p=item["payload"]
            reserved_names.update([p["old_witness_id"],p["new_witness_id"]])
            reserved_keys.update([bytes.fromhex(p["old_public_key_hex"]),
                                  bytes.fromhex(p["new_public_key_hex"])])
        all_names=list(publication_witnesses)+list(time_authorities)
        all_keys=list(publication_witnesses.values())+list(time_authorities.values())
        if (len(set(all_names))!=4 or len(set(all_keys))!=4
            or any(not isinstance(n,str) or not 1<=len(n)<=128
                   or n in reserved_names for n in all_names)
            or any(not isinstance(k,bytes) or len(k)!=32
                   or k in reserved_keys for k in all_keys)):
            return False,"EXTERNAL_ROOTS_NOT_INDEPENDENT"

        baseline,reason=verify_authenticated_revocation_lineage(**v89_parameters)
        if not baseline:
            return False,"V89_"+reason
        if _digest(root_publication_receipts)!=independently_pinned_publications_sha256:
            return False,"INDEPENDENT_PUBLICATION_PIN_MISMATCH"
        if (_digest(transition_time_attestations)!=
            independently_pinned_time_attestations_sha256):
            return False,"INDEPENDENT_TIME_AUTHORITY_PIN_MISMATCH"

        previous="0"*64
        last_publication=None
        for seq,(root,receipts) in enumerate(zip(roots,root_publication_receipts),1):
            if not isinstance(receipts,list) or len(receipts)!=2:
                return False,"PUBLICATION_WITNESS_QUORUM_INCOMPLETE"
            rp=root["payload"]
            if (rp["sequence"]!=seq or rp["previous_sha256"]!=previous):
                return False,"PUBLICATION_ROOT_LINEAGE_DIVERGENCE"
            witness_times=[]
            seen=set()
            for item in receipts:
                if not isinstance(item,dict) or not isinstance(item.get("payload"),dict):
                    return False,"MALFORMED_PUBLICATION_RECEIPT"
                signer=item["payload"].get("signer_id")
                if signer not in publication_witnesses or signer in seen:
                    return False,"DUPLICATE_OR_UNKNOWN_PUBLICATION_WITNESS"
                p=_check(item,key=publication_witnesses[signer],name=signer,
                    domain=PUB_DOMAIN,scope=PUB_SCOPE,fields=PUB_FIELDS)
                if (type(p["root_sequence"]) is not int
                    or p["root_sequence"]!=seq
                    or p["root_sha256"]!=_digest(root)
                    or p["previous_root_sha256"]!=previous
                    or p["revocations_sha256"]!=rp["revocations_sha256"]):
                    return False,"PUBLICATION_RECEIPT_BINDING_MISMATCH"
                stamp=_time(p["published_at"])
                if (stamp<_time(rp["effective_at"])
                    or (stamp-trusted_now).total_seconds()>MAX_TIME_DRIFT):
                    return False,"PUBLICATION_TIME_INVALID"
                witness_times.append(stamp)
                seen.add(signer)
            if set(seen)!=set(publication_witnesses):
                return False,"PUBLICATION_WITNESS_QUORUM_INCOMPLETE"
            if abs((witness_times[0]-witness_times[1]).total_seconds())>MAX_TIME_DRIFT:
                return False,"PUBLICATION_SPLIT_TIME"
            latest=max(witness_times)
            if last_publication is not None and latest<last_publication:
                return False,"PUBLICATION_TIME_ROLLBACK"
            last_publication=latest
            previous=_digest(root)

        for seq,(event,proofs) in enumerate(zip(transitions,transition_time_attestations),1):
            if not isinstance(proofs,list) or len(proofs)!=2:
                return False,"TIME_AUTHORITY_QUORUM_INCOMPLETE"
            witnessed=v89_parameters["witnessed_transitions"][seq-1]
            observed=[_time(item["payload"]["observed_at"]) for item in witnessed]
            seen=set()
            times=[]
            for item in proofs:
                if not isinstance(item,dict) or not isinstance(item.get("payload"),dict):
                    return False,"MALFORMED_TIME_AUTHORITY_PROOF"
                signer=item["payload"].get("signer_id")
                if signer not in time_authorities or signer in seen:
                    return False,"DUPLICATE_OR_UNKNOWN_TIME_AUTHORITY"
                p=_check(item,key=time_authorities[signer],name=signer,
                    domain=TIME_DOMAIN,scope=TIME_SCOPE,fields=TIME_FIELDS)
                if (type(p["transition_sequence"]) is not int
                    or p["transition_sequence"]!=seq
                    or p["transition_sha256"]!=_digest(event)
                    or p["v89_time_evidence_sha256"]!=_digest(witnessed)):
                    return False,"TIME_AUTHORITY_BINDING_MISMATCH"
                timestamp=_time(p["attested_at"])
                if (abs((timestamp-max(observed)).total_seconds())>MAX_TIME_DRIFT
                    or (timestamp-trusted_now).total_seconds()>MAX_TIME_DRIFT):
                    return False,"TIME_AUTHORITY_OBSERVATION_DIVERGENCE"
                times.append(timestamp)
                seen.add(signer)
            if set(seen)!=set(time_authorities):
                return False,"TIME_AUTHORITY_QUORUM_INCOMPLETE"
            if abs((times[0]-times[1]).total_seconds())>MAX_TIME_DRIFT:
                return False,"TIME_AUTHORITY_SPLIT_VIEW"
        return True,"VERIFIED_PUBLICATION_AND_TIME_INFORMATIONAL_GO13_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,
            InvalidSignature):
        return False,"UNTRUSTED_OR_INVALID_PUBLICATION_TIME_EVIDENCE"


def execution_permitted(*_args:Any,**_kwargs:Any)->bool:
    return False
