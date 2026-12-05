"""RIO v7.3 dual-governor signed auditor succession and historical notary audit.

The original auditor pair is independently pinned. Subsequent replacements
are signed by two separate, pinned governance keys and append-only recorded.
Old auditor keys remain usable ONLY for historical notary receipts whose
signed observation precedes their replacement/revocation effective time.
No auditor key is ever resurrected. Historical verification depends on
external latest-head pins, governance custody, and a trusted signing clock.
GO-13 DRAFT/HOLD/DENY; no issuance or activation.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime,timezone
from enum import Enum
import hashlib
import json
import sqlite3
from typing import Any,Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_release_review import _hex
from visitcard_v72_notary import (
    GENESIS as NOTARY_GENESIS,MAX_RECORDS,MAX_RECEIPT,_roots,_time,
    verify_auditor_receipt,
)
from visitcard_v5_security_review import EXTERNAL_BLOCKERS
from visitcard_witness_enrollment import _canonical

DOMAIN=b"PALACO-RIO-V73-AUDITOR-SUCCESSION\x00"
GENESIS=hashlib.sha256(b"PALACO-RIO-V73-SUCCESSION-GENESIS").hexdigest()
SCOPE="RIO-VISITCARD-V7.3-AUDITOR-SUCCESSION"
MAX_EVENTS=4096
FIELDS=frozenset({"version","scope","sequence","previous_sha256",
    "effective_at","old_auditors","new_auditors","new_public_keys","go13"})


class SuccessionState(str,Enum):
    VERIFIED_INFORMATIONAL="VERIFIED_INFORMATIONAL"
    HISTORICAL_QUARANTINE="HISTORICAL_QUARANTINE"
    BLOCKED="BLOCKED"


@dataclass(frozen=True)
class SuccessionReview:
    state:SuccessionState
    blockers:tuple[str,...]
    sequence:int|None=None
    head_sha256:str|None=None
    notary_sequence:int|None=None
    release_permitted:bool=False
    merge_permitted:bool=False
    activation_permitted:bool=False


def _deny(code:str)->SuccessionReview:
    return SuccessionReview(SuccessionState.BLOCKED,
                           tuple(sorted(set(EXTERNAL_BLOCKERS+(code,)))))


def _sig(value:Any)->bytes:
    if not isinstance(value,str) or len(value)!=86:
        raise ValueError("signature")
    data=base64.urlsafe_b64decode(value+"==")
    if len(data)!=64 or base64.urlsafe_b64encode(data).rstrip(b"=").decode()!=value:
        raise ValueError("noncanonical signature")
    return data


def _pub(value:Any)->bytes:
    if not isinstance(value,str) or len(value)!=43:
        raise ValueError("public key encoding")
    data=base64.urlsafe_b64decode(value+"==")
    if len(data)!=32 or base64.urlsafe_b64encode(data).rstrip(b"=").decode()!=value:
        raise ValueError("public key")
    return data


def _initial(roots:Any,ids:Any,governors:Any,governor_ids:Any)->bool:
    return (_roots(roots,ids) and _roots(governors,governor_ids)
            and not set(ids).intersection(governor_ids)
            and not set(roots.values()).intersection(governors.values()))


def initialize_succession_ledger(db:sqlite3.Connection)->None:
    if not isinstance(db,sqlite3.Connection) or db.in_transaction:
        raise ValueError("invalid database")
    db.executescript("""
    CREATE TABLE IF NOT EXISTS rio_v73_succession(
      sequence INTEGER PRIMARY KEY,
      evidence_json TEXT NOT NULL,
      previous_sha256 TEXT NOT NULL,
      head_sha256 TEXT NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS rio_v73_no_update
      BEFORE UPDATE ON rio_v73_succession
      BEGIN SELECT RAISE(ABORT,'immutable auditor succession'); END;
    CREATE TRIGGER IF NOT EXISTS rio_v73_no_delete
      BEFORE DELETE ON rio_v73_succession
      BEGIN SELECT RAISE(ABORT,'immutable auditor succession'); END;
    """)


def _verify_event(record:Any,*,seq:int,previous:str,
    old_ids:tuple[str,str],governor_keys:Mapping[str,bytes],
    governor_ids:tuple[str,str],previous_at:datetime|None,
    retired_ids:set[str],retired_keys:set[bytes],
)->tuple[tuple[str,str],dict[str,bytes],datetime]|None:
    try:
        if not isinstance(record,dict) or set(record)!={"payload","signatures"}:
            return None
        payload=record["payload"]
        if (not isinstance(payload,dict) or set(payload)!=FIELDS
            or type(payload["version"]) is not int or payload["version"]!=1
            or payload["scope"]!=SCOPE or payload["go13"]!="HOLD"
            or type(payload["sequence"]) is not int or payload["sequence"]!=seq
            or payload["previous_sha256"]!=previous
            or payload["old_auditors"]!=list(old_ids)):
            return None
        effective=_time(payload["effective_at"])
        if previous_at is not None and effective<=previous_at:
            return None
        ids=payload["new_auditors"]
        keys=payload["new_public_keys"]
        if (not isinstance(ids,list) or len(ids)!=2 or ids[0]==ids[1]
            or any(not isinstance(n,str) or not 1<=len(n)<=128 for n in ids)
            or not isinstance(keys,dict) or set(keys)!=set(ids)):
            return None
        parsed={n:_pub(keys[n]) for n in ids}
        if (parsed[ids[0]]==parsed[ids[1]]
            or any(n in retired_ids or n in governor_ids for n in ids)
            or any(k in retired_keys or k in governor_keys.values()
                   for k in parsed.values())):
            return None
        sigs=record["signatures"]
        if not isinstance(sigs,dict) or set(sigs)!=set(governor_ids):
            return None
        data=_canonical(payload)
        for governor in governor_ids:
            Ed25519PublicKey.from_public_bytes(governor_keys[governor]).verify(
                _sig(sigs[governor]),DOMAIN+governor.encode()+b"\x00"+data
            )
        return tuple(ids),parsed,effective
    except (TypeError,ValueError,KeyError,AttributeError,OverflowError,InvalidSignature):
        return None


def _chain(db:sqlite3.Connection,*,initial_keys:Mapping[str,bytes],
    initial_ids:tuple[str,str],governor_keys:Mapping[str,bytes],
    governor_ids:tuple[str,str],
)->tuple[int,str,list[tuple[datetime,tuple[str,str],dict[str,bytes]]]]|None:
    try:
        if not _initial(initial_keys,initial_ids,governor_keys,governor_ids):
            return None
        rows=db.execute("""SELECT sequence,evidence_json,previous_sha256,
                            head_sha256 FROM rio_v73_succession
                            ORDER BY sequence""").fetchall()
        if len(rows)>MAX_EVENTS:
            return None
        head=GENESIS
        ids=initial_ids
        keys=dict(initial_keys)
        retired_ids=set()
        retired_keys=set()
        snapshots=[]
        previous_at=None
        for sequence,raw,prev,stored in rows:
            if (type(sequence) is not int or sequence!=len(snapshots)+1
                or not isinstance(raw,str) or not 0<len(raw.encode())<=4096
                or prev!=head or not _hex(stored)):
                return None
            event=json.loads(raw)
            if _canonical(event)!=raw.encode():
                return None
            # Retiring the current pair is part of this very transition:
            # their names and keys must not re-enter under a new identity.
            retired_ids.update(ids)
            retired_keys.update(keys.values())
            result=_verify_event(event,seq=sequence,previous=head,old_ids=ids,
                governor_keys=governor_keys,governor_ids=governor_ids,
                previous_at=previous_at,retired_ids=retired_ids,
                retired_keys=retired_keys)
            if result is None:
                return None
            digest=hashlib.sha256(_canonical({
                "version":1,"sequence":sequence,"previous_sha256":head,
                "event_sha256":hashlib.sha256(raw.encode()).hexdigest(),
                "go13":"HOLD"
            })).hexdigest()
            if digest!=stored:
                return None
            next_ids,next_keys,effective=result
            retired_ids.update(ids)
            retired_keys.update(keys.values())
            ids=next_ids
            keys=next_keys
            previous_at=effective
            snapshots.append((effective,ids,keys))
            head=digest
        return len(rows),head,snapshots
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,OverflowError):
        return None


def append_auditor_succession(db:sqlite3.Connection,*,event:Any,
    initial_keys:Mapping[str,bytes],initial_ids:tuple[str,str],
    governor_keys:Mapping[str,bytes],governor_ids:tuple[str,str],
    independently_pinned_sequence:int,independently_pinned_head_sha256:str,
)->SuccessionReview:
    if (not isinstance(db,sqlite3.Connection) or db.in_transaction
        or type(independently_pinned_sequence) is not int
        or not 0<=independently_pinned_sequence<MAX_EVENTS
        or not _hex(independently_pinned_head_sha256)):
        return _deny("INVALID_SUCCESSION_CAS")
    try:
        db.execute("BEGIN IMMEDIATE")
        chain=_chain(db,initial_keys=initial_keys,initial_ids=initial_ids,
                     governor_keys=governor_keys,governor_ids=governor_ids)
        if chain is None or chain[:2]!=(
            independently_pinned_sequence,independently_pinned_head_sha256
        ):
            db.rollback()
            return _deny("SUCCESSION_CHAIN_PIN_INVALID")
        old_ids=chain[2][-1][1] if chain[2] else initial_ids
        previous_at=chain[2][-1][0] if chain[2] else None
        old_keys=chain[2][-1][2] if chain[2] else dict(initial_keys)
        retired_ids=set(initial_ids)
        retired_keys=set(initial_keys.values())
        for _,ids,keys in chain[2]:
            retired_ids.update(ids)
            retired_keys.update(keys.values())
        # The superseded pair also becomes permanently retired.
        if _verify_event(event,seq=chain[0]+1,previous=chain[1],
            old_ids=old_ids,governor_keys=governor_keys,
            governor_ids=governor_ids,previous_at=previous_at,
            retired_ids=retired_ids,retired_keys=retired_keys) is None:
            db.rollback()
            return _deny("SUCCESSION_SIGNATURE_OR_REPLACEMENT_INVALID")
        raw=_canonical(event)
        if len(raw)>4096:
            db.rollback()
            return _deny("SUCCESSION_EVENT_OVERSIZED")
        head=hashlib.sha256(_canonical({
            "version":1,"sequence":chain[0]+1,"previous_sha256":chain[1],
            "event_sha256":hashlib.sha256(raw).hexdigest(),"go13":"HOLD"
        })).hexdigest()
        db.execute("""INSERT INTO rio_v73_succession
            (sequence,evidence_json,previous_sha256,head_sha256)
            VALUES(?,?,?,?)""",(chain[0]+1,raw.decode(),chain[1],head))
        updated=_chain(db,initial_keys=initial_keys,initial_ids=initial_ids,
                       governor_keys=governor_keys,governor_ids=governor_ids)
        if updated is None or updated[:2]!=(chain[0]+1,head):
            db.rollback()
            return _deny("SUCCESSION_POSTWRITE_INVALID")
        db.commit()
        return SuccessionReview(SuccessionState.HISTORICAL_QUARANTINE,
            EXTERNAL_BLOCKERS,chain[0]+1,head)
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,OverflowError):
        if db.in_transaction:
            db.rollback()
        return _deny("SUCCESSION_APPEND_FAILED")


def inspect_succession_and_notary(db:sqlite3.Connection,*,
    initial_keys:Mapping[str,bytes],initial_ids:tuple[str,str],
    governor_keys:Mapping[str,bytes],governor_ids:tuple[str,str],
    independently_pinned_sequence:int,independently_pinned_head_sha256:str,
    independently_pinned_notary_sequence:int,
    independently_pinned_notary_head_sha256:str,
)->SuccessionReview:
    """Reverify old notary receipts with historical keys, never current keys."""
    if (not isinstance(db,sqlite3.Connection) or db.in_transaction
        or type(independently_pinned_sequence) is not int
        or type(independently_pinned_notary_sequence) is not int
        or not _hex(independently_pinned_head_sha256)
        or not _hex(independently_pinned_notary_head_sha256)):
        return _deny("INVALID_HISTORICAL_PIN")
    try:
        db.execute("BEGIN")
        roster=_chain(db,initial_keys=initial_keys,initial_ids=initial_ids,
                      governor_keys=governor_keys,governor_ids=governor_ids)
        if roster is None or roster[:2]!=(independently_pinned_sequence,
                                         independently_pinned_head_sha256):
            db.rollback()
            return _deny("SUCCESSION_ROLLBACK_OR_SPLIT_VIEW")
        rows=db.execute("""SELECT sequence,bundle_sha256,evidence_json,
                    previous_sha256,head_sha256 FROM rio_v72_notary
                    ORDER BY sequence""").fetchall()
        if len(rows)>MAX_RECORDS:
            db.rollback()
            return _deny("NOTARY_RECORD_LIMIT_EXCEEDED")
        head=NOTARY_GENESIS
        seen=set()
        last_at=None
        for seq,bundle,raw,prev,saved in rows:
            if (type(seq) is not int or seq!=len(seen)+1
                or not _hex(bundle) or bundle in seen or prev!=head
                or not isinstance(raw,str) or not 0<len(raw.encode())<=MAX_RECEIPT*2+1024
                or not _hex(saved)):
                db.rollback()
                return _deny("HISTORIC_NOTARY_CHAIN_INVALID")
            seen.add(bundle)
            obj=json.loads(raw)
            if (not isinstance(obj,dict) or set(obj)!={
                "version","bundle_sha256","receipts","go13"
            } or _canonical(obj)!=raw.encode() or obj["version"]!=1
                or obj["go13"]!="HOLD" or obj["bundle_sha256"]!=bundle
                or not isinstance(obj["receipts"],list)
                or len(obj["receipts"])!=2):
                db.rollback()
                return _deny("HISTORIC_NOTARY_PAYLOAD_INVALID")
            notes=obj["receipts"]
            first=notes[0]["payload"]
            time=_time(first["observed_at"])
            if last_at is not None and time<last_at:
                db.rollback()
                return _deny("HISTORIC_NOTARY_TIMESTAMP_ROLLBACK")
            ids=initial_ids
            keys=dict(initial_keys)
            for effective,new_ids,new_keys in roster[2]:
                if time>=effective:
                    ids=new_ids
                    keys=new_keys
            for identity,note in zip(ids,notes):
                p=note["payload"]
                if (_time(p["observed_at"])!=time
                    or not verify_auditor_receipt(
                        note,pinned_auditor_keys=keys,expected_auditor_id=identity,
                        expected_bundle_sha256=bundle,
                        expected_audit_sequence=first["audit_sequence"],
                        expected_audit_head_sha256=first["audit_head_sha256"],
                        expected_proof_sequence=first["proof_sequence"],
                        expected_proof_head_sha256=first["proof_head_sha256"],
                        expected_notary_sequence=seq,
                        expected_previous_notary_sha256=head,
                        now=time
                    )):
                    db.rollback()
                    return _deny("REVOKED_OR_INVALID_HISTORIC_AUDITOR")
            expected=hashlib.sha256(_canonical({
                "version":1,"sequence":seq,"previous_sha256":head,
                "evidence_sha256":hashlib.sha256(raw.encode()).hexdigest(),
                "bundle_sha256":bundle,"go13":"HOLD"
            })).hexdigest()
            if expected!=saved:
                db.rollback()
                return _deny("HISTORIC_NOTARY_HEAD_TAMPERED")
            head=saved
            last_at=time
        db.rollback()
        if (len(rows),head)!=(independently_pinned_notary_sequence,
                             independently_pinned_notary_head_sha256):
            return _deny("HISTORIC_NOTARY_PIN_MISMATCH")
        return SuccessionReview(SuccessionState.VERIFIED_INFORMATIONAL,
            EXTERNAL_BLOCKERS,roster[0],roster[1],len(rows))
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,OverflowError):
        if db.in_transaction:
            db.rollback()
        return _deny("HISTORIC_AUDITOR_REVIEW_FAILED")


def execution_permitted(result:SuccessionReview)->bool:
    return False
