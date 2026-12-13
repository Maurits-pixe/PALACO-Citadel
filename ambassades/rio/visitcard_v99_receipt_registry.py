"""RIO v9.9 independently receipted gossip and irreversible conflict ledger.

Checks two distinct Ed25519 receipt authorities for each exact signed v9.8
witness observation. Replays an externally pinned append-only conflict log.
Discovered equivocation remains quarantined; no auto-recovery or release.

This module verifies supplied histories; durability requires independently
retained external checkpoints and is not an implemented storage service.
GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_v91_publication_log import merkle_root
from visitcard_v98_witness_gossip import verify_independent_witness_gossip
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

DOMAIN=b"PALACO-RIO-V99-GOSSIP-RECEIPT\x00"
SCOPE="RIO-VISITCARD-V9.9-GOSSIP-RECEIPT"
CONFLICT_SCOPE="RIO-VISITCARD-V9.9-CONFLICT-LEDGER"
MAX_ITEMS=8192
MAX_BYTES=16384
RECEIPT_FIELDS={"version","scope","recipient_id","gossip_witness_id",
 "observation_sequence","observation_sha256","observed_at","go13"}
CONFLICT_FIELDS={"version","scope","sequence","previous_sha256",
 "gossip_witness_id","observation_sequence","canonical_sha256",
 "conflicting_sha256","status","go13"}
GENESIS=_digest({"scope":CONFLICT_SCOPE,"sequence":0,"go13":"HOLD"})


def _utc(value:Any)->datetime:
    if not isinstance(value,str) or len(value)>64:
        raise ValueError("invalid receipt time")
    stamp=datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError("timezone missing")
    return stamp.astimezone(timezone.utc)


def _envelope(item:Any, key:bytes, identity:str, *,domain:bytes, fields:set[str])->dict:
    if (not isinstance(item,dict) or set(item)!={"payload","signature"}
        or not isinstance(item["payload"],dict)
        or set(item["payload"])!=fields
        or len(_canonical(item))>MAX_BYTES):
        raise ValueError("invalid receipt envelope")
    Ed25519PublicKey.from_public_bytes(key).verify(
        _sig(item["signature"]),
        domain+identity.encode()+b"\x00"+_canonical(item["payload"]))
    return item["payload"]


def verify_gossip_receipt_registry(*,
    v98_parameters:Mapping[str,Any],
    receipt_authorities:Mapping[str,bytes],
    witnessed_receipts:Mapping[str,list[list[dict]]],
    independently_pinned_receipt_sha256:str,
    independently_pinned_receipt_merkle_root_sha256:str,
    historical_conflict_ledger:list[dict],
    independently_pinned_previous_conflicts:list[dict],
    independently_pinned_previous_conflict_sha256:str,
    independently_pinned_conflict_head_sha256:str,
    independently_pinned_conflict_merkle_root_sha256:str,
    trusted_now:datetime,
)->tuple[bool,str]:
    """Fail closed on receipt replay, receipt equivocation or conflict erase."""
    try:
        if (not isinstance(v98_parameters,Mapping)
            or not isinstance(receipt_authorities,Mapping)
            or len(receipt_authorities)!=2
            or not isinstance(witnessed_receipts,Mapping)
            or not isinstance(historical_conflict_ledger,list)
            or not isinstance(independently_pinned_previous_conflicts,list)
            or len(historical_conflict_ledger)>MAX_ITEMS
            or not isinstance(trusted_now,datetime)
            or trusted_now.tzinfo is None
            or any(not _hex(s) or s!=s.lower() for s in (
                independently_pinned_receipt_sha256,
                independently_pinned_receipt_merkle_root_sha256,
                independently_pinned_previous_conflict_sha256,
                independently_pinned_conflict_head_sha256,
                independently_pinned_conflict_merkle_root_sha256))):
            return False,"INVALID_V99_CONFIGURATION"
        now=trusted_now.astimezone(timezone.utc)
        identities=list(receipt_authorities)
        keys=list(receipt_authorities.values())
        gossip=v98_parameters["independent_gossip_witnesses"]
        publication=v98_parameters["v97_parameters"]["publication_witness_keys"]
        archive=v98_parameters["v97_parameters"]["v96_parameters"]["custodian_public_keys"]
        reserved_names=set(gossip)|set(publication)|set(archive)
        reserved_keys=set(gossip.values())|set(publication.values())|set(archive.values())
        if (len(set(identities))!=2 or len(set(keys))!=2
            or any(not isinstance(n,str) or not 1<=len(n)<=128
                   or n in reserved_names for n in identities)
            or any(not isinstance(key,bytes) or len(key)!=32
                   or key in reserved_keys for key in keys)):
            return False,"RECEIPT_AUTHORITY_INDEPENDENCE_INVALID"
        histories=v98_parameters["witnessed_histories"]
        if (set(witnessed_receipts)!=set(gossip)
            or set(histories)!=set(gossip)):
            return False,"RECEIPT_WITNESS_COVERAGE_INCOMPLETE"

        seen_global=set()
        records=[]
        for witness in sorted(gossip):
            history=histories[witness]
            rows=witnessed_receipts[witness]
            if (not isinstance(rows,list) or len(rows)!=len(history)
                or len(rows)>MAX_ITEMS):
                return False,"RECEIPT_HISTORY_LENGTH_MISMATCH"
            for seq,(observation,receipts) in enumerate(zip(history,rows),1):
                if not isinstance(receipts,list) or len(receipts)!=2:
                    return False,"RECEIPT_DUAL_QUORUM_INCOMPLETE"
                seen=set()
                for receipt in receipts:
                    if (not isinstance(receipt,dict) or
                        not isinstance(receipt.get("payload"),dict)):
                        return False,"RECEIPT_MALFORMED"
                    authority=receipt["payload"].get("recipient_id")
                    if authority not in receipt_authorities or authority in seen:
                        return False,"RECEIPT_AUTHORITY_REPLAY_OR_DUPLICATE"
                    p=_envelope(receipt,receipt_authorities[authority],authority,
                                domain=DOMAIN,fields=RECEIPT_FIELDS)
                    if (type(p["version"]) is not int or p["version"]!=1
                        or p["scope"]!=SCOPE or p["go13"]!="HOLD"
                        or type(p["observation_sequence"]) is not int
                        or p["observation_sequence"]!=seq
                        or p["gossip_witness_id"]!=witness
                        or p["observation_sha256"]!=_digest(observation)):
                        return False,"RECEIPT_EXACT_OBSERVATION_BINDING_INVALID"
                    stamp=_utc(p["observed_at"])
                    if (stamp-now).total_seconds()>30:
                        return False,"RECEIPT_FUTURE_TIME_INVALID"
                    receipt_key=(authority,witness,seq)
                    if receipt_key in seen_global:
                        return False,"RECEIPT_REPLAY_DETECTED"
                    seen_global.add(receipt_key)
                    seen.add(authority)
                if seen!=set(receipt_authorities):
                    return False,"RECEIPT_DUAL_QUORUM_INCOMPLETE"
                records.append({"witness_id":witness,"sequence":seq,
                                "receipts":receipts})
        if (_digest(records)!=independently_pinned_receipt_sha256
            or merkle_root(records)!=
                independently_pinned_receipt_merkle_root_sha256):
            return False,"INDEPENDENT_RECEIPT_HISTORY_PIN_MISMATCH"

        if (_digest(independently_pinned_previous_conflicts)!=
                independently_pinned_previous_conflict_sha256
            or len(historical_conflict_ledger)<
                len(independently_pinned_previous_conflicts)
            or historical_conflict_ledger[:len(
                independently_pinned_previous_conflicts)]!=
                independently_pinned_previous_conflicts):
            return False,"CONFLICT_HISTORY_ROLLBACK_OR_FORK"
        previous=GENESIS
        seen_conflicts=set()
        for seq,event in enumerate(historical_conflict_ledger,1):
            if (not isinstance(event,dict) or set(event)!=CONFLICT_FIELDS
                or len(_canonical(event))>MAX_BYTES
                or type(event["version"]) is not int or event["version"]!=1
                or event["scope"]!=CONFLICT_SCOPE
                or type(event["sequence"]) is not int or event["sequence"]!=seq
                or event["previous_sha256"]!=previous
                or event["status"]!="QUARANTINED"
                or event["go13"]!="HOLD"
                or event["gossip_witness_id"] not in gossip
                or type(event["observation_sequence"]) is not int
                or event["observation_sequence"]<1
                or any(not _hex(event[name]) or event[name]!=event[name].lower()
                       for name in ("canonical_sha256","conflicting_sha256"))):
                return False,"CONFLICT_LEDGER_RECORD_INVALID"
            witness=event["gossip_witness_id"]
            index=event["observation_sequence"]-1
            if (index>=len(histories[witness])
                or event["canonical_sha256"]!=_digest(histories[witness][index])
                or event["canonical_sha256"]==event["conflicting_sha256"]):
                return False,"CONFLICT_LEDGER_EVIDENCE_BINDING_INVALID"
            unique=(witness,index,event["conflicting_sha256"])
            if unique in seen_conflicts:
                return False,"CONFLICT_LEDGER_REPLAY_DETECTED"
            seen_conflicts.add(unique)
            previous=_digest(event)
        if (previous!=independently_pinned_conflict_head_sha256
            or merkle_root(historical_conflict_ledger)!=
                independently_pinned_conflict_merkle_root_sha256):
            return False,"INDEPENDENT_CONFLICT_HEAD_PIN_MISMATCH"

        # Nothing in this layer may hide a signed split-view shown to v9.8.
        if v98_parameters["conflicting_observations"]:
            baseline,reason=verify_independent_witness_gossip(**v98_parameters)
            if not baseline:
                return False,"V98_"+reason
            return False,"QUARANTINED_GOSSIP_CONFLICT"
        baseline,reason=verify_independent_witness_gossip(**v98_parameters)
        if not baseline:
            return False,"V98_"+reason
        if historical_conflict_ledger:
            return False,"DURABLE_CONFLICT_QUARANTINE_HOLD"
        return True,"VERIFIED_GOSSIP_RECEIPTS_INFORMATIONAL_GO13_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,OverflowError,
            InvalidSignature,RecursionError):
        return False,"UNTRUSTED_OR_INVALID_GOSSIP_RECEIPT_LEDGER"


def execution_permitted(*_args:Any,**_kwargs:Any)->bool:
    return False
