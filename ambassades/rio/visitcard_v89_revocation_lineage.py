"""RIO v8.9 authenticated revocation-root lineage and transition-time witnesses.

Fail-closed, read-only historical assurance. Authority-signed revocation root
checkpoints and independently witnessed transition-time exhibits extend the
v8.8 proof. Signed timestamps are claims, not certified real-world clocks.
No authority is granted: GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v73_auditor_succession import _sig
from visitcard_v72_notary import _time
from visitcard_v74_trusted_time import _digest
from visitcard_v88_external_checkpoint import verify_external_transport_checkpoint
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

ROOT_DOMAIN=b"PALACO-RIO-V89-REVOCATION-ROOT\x00"
TIME_DOMAIN=b"PALACO-RIO-V89-TRANSITION-TIME\x00"
ROOT_SCOPE="RIO-VISITCARD-V8.9-REVOCATION-ROOT"
TIME_SCOPE="RIO-VISITCARD-V8.9-TRANSITION-TIME"
ROOT_FIELDS={"version","scope","authority_id","sequence","previous_sha256",
             "revocations_sha256","effective_at","go13"}
TIME_FIELDS={"version","scope","signer_id","sequence","transition_sha256",
             "previous_root_sha256","observed_at","go13"}
MAX_TRANSITIONS=4096
MAX_BYTES=16384


def _check_envelope(item: Any, *, public_key:bytes, signer:str,
                    domain:bytes, scope:str, fields:set[str]) -> dict:
    if (not isinstance(item,dict) or set(item)!={"payload","signature"}
        or not isinstance(item["payload"],dict)
        or set(item["payload"])!=fields
        or not isinstance(public_key,bytes) or len(public_key)!=32
        or not isinstance(signer,str) or not 1<=len(signer)<=128
        or len(_canonical(item))>MAX_BYTES):
        raise ValueError("invalid signature envelope")
    payload=item["payload"]
    if (type(payload["version"]) is not int or payload["version"]!=1
        or payload["scope"]!=scope or payload["go13"]!="HOLD"):
        raise ValueError("invalid signed subject")
    Ed25519PublicKey.from_public_bytes(public_key).verify(
        _sig(item["signature"]),
        domain+signer.encode()+b"\x00"+_canonical(payload))
    return payload


def verify_authenticated_revocation_lineage(*,
    v88_parameters:Mapping[str,Any],
    revocation_authority_id:str,
    revocation_authority_public_key:bytes,
    signed_revocation_roots:list[dict],
    independently_pinned_root_sha256:str,
    independent_time_witnesses:Mapping[str,bytes],
    witnessed_transitions:list[dict],
    independently_pinned_time_evidence_sha256:str,
    trusted_now:datetime,
) -> tuple[bool,str]:
    """Cross-check verified v8.8 evidence against signed roots and times."""
    try:
        if (not isinstance(v88_parameters,Mapping)
            or not isinstance(signed_revocation_roots,list)
            or not 1<=len(signed_revocation_roots)<=MAX_TRANSITIONS
            or not isinstance(witnessed_transitions,list)
            or not isinstance(independent_time_witnesses,Mapping)
            or len(independent_time_witnesses)!=2
            or not isinstance(trusted_now,datetime)
            or trusted_now.tzinfo is None
            or not _hex(independently_pinned_root_sha256)
            or not _hex(independently_pinned_time_evidence_sha256)):
            return False,"INVALID_V89_CONFIGURATION"
        v87=v88_parameters["v87_parameters"]
        events=v87["succession_events"]
        if (not isinstance(events,list) or len(events)>MAX_TRANSITIONS
            or len(witnessed_transitions)!=len(events)):
            return False,"TRANSITION_HISTORY_LENGTH_MISMATCH"
        v86=v87["v86_parameters"]
        v85=v86["v85_parameters"]
        v82=v85["v82_parameters"]
        ids=(set(v82["sender_keys"])|set(v82["recipient_keys"])|
             {v85["issuer_id"],v86["transport_witness_id"],
              v87["independently_pinned_initial_witness_id"]}|
             set(v88_parameters["independent_observers"]))
        keys=(set(v82["sender_keys"].values())|
              set(v82["recipient_keys"].values())|
              set(v88_parameters["independent_observers"].values())|
              {v85["issuer_public_key"],v86["transport_witness_public_key"],
               v87["independently_pinned_initial_public_key"]})
        for item in events:
            ids.update([item["payload"]["old_witness_id"],
                        item["payload"]["new_witness_id"]])
            keys.update([bytes.fromhex(item["payload"]["old_public_key_hex"]),
                         bytes.fromhex(item["payload"]["new_public_key_hex"])])
        witness_ids=list(independent_time_witnesses)
        witness_keys=list(independent_time_witnesses.values())
        if (not isinstance(revocation_authority_id,str)
            or not 1<=len(revocation_authority_id)<=128
            or revocation_authority_id in ids or
            revocation_authority_id in witness_ids
            or not isinstance(revocation_authority_public_key,bytes)
            or len(revocation_authority_public_key)!=32
            or revocation_authority_public_key in keys
            or len(set(witness_keys))!=2
            or any(not isinstance(n,str) or not 1<=len(n)<=128
                   or n in ids for n in witness_ids)
            or any(not isinstance(k,bytes) or len(k)!=32
                   or k in keys or k==revocation_authority_public_key
                   for k in witness_keys)):
            return False,"AUTHORITY_OR_WITNESS_INDEPENDENCE_INVALID"

        baseline, reason=verify_external_transport_checkpoint(**v88_parameters)
        if not baseline:
            return False,"V88_"+reason
        previous="0"*64
        prior_time=None
        root_time=None
        for seq,root in enumerate(signed_revocation_roots,1):
            rp=_check_envelope(root,public_key=revocation_authority_public_key,
                signer=revocation_authority_id,domain=ROOT_DOMAIN,
                scope=ROOT_SCOPE,fields=ROOT_FIELDS)
            if (rp["authority_id"]!=revocation_authority_id
                or type(rp["sequence"]) is not int or rp["sequence"]!=seq
                or rp["previous_sha256"]!=previous
                or not _hex(rp["revocations_sha256"])):
                return False,"SIGNED_REVOCATION_ROOT_MISMATCH"
            root_time=_time(rp["effective_at"])
            if prior_time is not None and root_time<prior_time:
                return False,"SIGNED_ROOT_TIME_ROLLBACK"
            previous=_digest(root)
            prior_time=root_time
        if (previous!=independently_pinned_root_sha256
            or signed_revocation_roots[-1]["payload"]["revocations_sha256"]
                !=v88_parameters["independently_pinned_revocations_sha256"]):
            return False,"SIGNED_REVOCATION_ROOT_MISMATCH"
        if ((root_time-trusted_now).total_seconds()>30 or
            (trusted_now-root_time).total_seconds()>300):
            return False,"SIGNED_ROOT_TIME_OUTSIDE_WINDOW"
        if _digest(witnessed_transitions)!=independently_pinned_time_evidence_sha256:
            return False,"INDEPENDENT_TIME_EVIDENCE_PIN_MISMATCH"
        latest=root_time
        for seq,(transition,proofs) in enumerate(zip(events,witnessed_transitions),1):
            if (not isinstance(proofs,list) or len(proofs)!=2):
                return False,"TRANSITION_TIME_QUORUM_INCOMPLETE"
            signed_times=[]
            seen=set()
            for item in proofs:
                if not isinstance(item,dict) or not isinstance(
                    item.get("payload"),dict):
                    return False,"MALFORMED_TRANSITION_TIME_PROOF"
                signer=item["payload"].get("signer_id")
                if signer not in independent_time_witnesses or signer in seen:
                    return False,"DUPLICATE_OR_UNKNOWN_TIME_WITNESS"
                p=_check_envelope(item,
                    public_key=independent_time_witnesses[signer],
                    signer=signer,domain=TIME_DOMAIN,scope=TIME_SCOPE,
                    fields=TIME_FIELDS)
                if (p["signer_id"]!=signer
                    or type(p["sequence"]) is not int or p["sequence"]!=seq
                    or p["transition_sha256"]!=_digest(transition)
                    or p["previous_root_sha256"]!=
                        v87["independently_pinned_initial_public_key"].hex()):
                    return False,"TRANSITION_TIME_SUBJECT_MISMATCH"
                moment=_time(p["observed_at"])
                if (moment-trusted_now).total_seconds()>30:
                    return False,"TRANSITION_TIME_FUTURE"
                signed_times.append(moment)
                seen.add(signer)
            if set(seen)!=set(independent_time_witnesses):
                return False,"TRANSITION_TIME_QUORUM_INCOMPLETE"
            if abs((signed_times[0]-signed_times[1]).total_seconds())>30:
                return False,"TRANSITION_TIME_WITNESS_SPLIT"
            observed=max(signed_times)
            if seq>1 and observed<latest:
                return False,"TRANSITION_TIME_ROLLBACK"
            # An old witness revoked before its independently witnessed
            # transition may no longer consent to that transition.
            prior=transition["payload"]
            for rev in v88_parameters["historical_revocations"]:
                if (rev["witness_id"]==prior["old_witness_id"]
                    and rev["public_key_hex"]==prior["old_public_key_hex"]
                    and _time(rev["effective_at"])<=observed):
                    return False,"REVOKED_WITNESS_SIGNED_SUCCESSION"
            latest=observed
        return True,"VERIFIED_REVOCATION_AND_TIME_INFORMATIONAL_GO13_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,
            InvalidSignature):
        return False,"UNTRUSTED_OR_INVALID_REVOCATION_LINEAGE"


def execution_permitted(*_args:Any,**_kwargs:Any)->bool:
    return False
