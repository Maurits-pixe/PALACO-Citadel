"""RIO v7.2 dual-auditor notarization of independently pinned v7.1 bundles.

Accepts two externally produced, Ed25519-signed audit acknowledgements,
checks the entire v7.1 offline audit bundle and appends a local immutable
notary ledger. This does not issue keys, contact auditors, or notarize
anything remotely. Latest sequence/head pins MUST be held independently.
Every outcome is informational/quarantined; GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
from datetime import datetime,timedelta,timezone
from enum import Enum
import hashlib
import json
import sqlite3
from typing import Any,Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_release_review import _hex
from visitcard_v71_audit_bundle import BundleState,verify_atomic_audit_bundle
from visitcard_v5_security_review import EXTERNAL_BLOCKERS
from visitcard_witness_enrollment import _canonical

DOMAIN=b"PALACO-RIO-V72-INDEPENDENT-AUDITOR-RECEIPT\x00"
SCOPE="RIO-VISITCARD-V7.2-AUDITOR-RECEIPT"
GENESIS=hashlib.sha256(b"PALACO-RIO-V72-NOTARY-GENESIS").hexdigest()
MAX_AGE=timedelta(minutes=15)
MAX_RECORDS=100000
MAX_RECEIPT=2048
FIELDS=frozenset({
    "version","scope","auditor_id","bundle_sha256",
    "audit_sequence","audit_head_sha256","proof_sequence","proof_head_sha256",
    "notary_sequence","previous_notary_sha256",
    "observed_at","expires_at","decision","go13"
})


class NotaryState(str,Enum):
    ACKNOWLEDGED_QUARANTINED="ACKNOWLEDGED_QUARANTINED"
    VERIFIED_INFORMATIONAL="VERIFIED_INFORMATIONAL"
    HISTORICAL_QUARANTINE="HISTORICAL_QUARANTINE"
    BLOCKED="BLOCKED"


@dataclass(frozen=True)
class NotaryReview:
    state:NotaryState
    blockers:tuple[str,...]
    sequence:int|None=None
    head_sha256:str|None=None
    bundle_sha256:str|None=None
    release_permitted:bool=False
    merge_permitted:bool=False
    activation_permitted:bool=False


def _deny(code:str)->NotaryReview:
    return NotaryReview(NotaryState.BLOCKED,
                       tuple(sorted(set(EXTERNAL_BLOCKERS+(code,)))))


def _utc(value:datetime)->datetime:
    if not isinstance(value,datetime) or value.utcoffset() is None:
        raise ValueError("trusted aware clock needed")
    return value.astimezone(timezone.utc)


def _time(value:Any)->datetime:
    if not isinstance(value,str):
        raise ValueError("timestamp")
    d=datetime.fromisoformat(value.replace("Z","+00:00"))
    return _utc(d)


def _signature(value:Any)->bytes:
    if not isinstance(value,str) or len(value)!=86:
        raise ValueError("signature length")
    raw=base64.urlsafe_b64decode(value+"==")
    if len(raw)!=64 or base64.urlsafe_b64encode(raw).rstrip(b"=").decode()!=value:
        raise ValueError("noncanonical signature")
    return raw


def _roots(keys:Any,identities:Any)->bool:
    return (isinstance(keys,Mapping) and isinstance(identities,tuple)
            and len(identities)==2 and identities[0]!=identities[1]
            and all(isinstance(i,str) and 1<=len(i)<=128 for i in identities)
            and all(isinstance(keys.get(i),bytes) and len(keys[i])==32
                    for i in identities)
            and keys[identities[0]]!=keys[identities[1]])


def verify_auditor_receipt(receipt:Any,*,pinned_auditor_keys:Mapping[str,bytes],
    expected_auditor_id:str,expected_bundle_sha256:str,
    expected_audit_sequence:int,expected_audit_head_sha256:str,
    expected_proof_sequence:int,expected_proof_head_sha256:str,
    expected_notary_sequence:int,expected_previous_notary_sha256:str,
    now:datetime)->bool:
    """A signed receipt binds the exact package, lineage and notary CAS."""
    try:
        if (not isinstance(receipt,dict)
            or set(receipt)!={"payload","auditor_id","signature"}):
            return False
        p=receipt["payload"]
        if (not isinstance(p,dict) or set(p)!=FIELDS
            or receipt["auditor_id"]!=expected_auditor_id
            or p["auditor_id"]!=expected_auditor_id
            or type(p["version"]) is not int or p["version"]!=1
            or p["scope"]!=SCOPE or p["go13"]!="HOLD"
            or p["decision"]!="AUDIT_ACCEPTED_INFORMATIONAL"):
            return False
        expectations={
            "bundle_sha256":expected_bundle_sha256,
            "audit_sequence":expected_audit_sequence,
            "audit_head_sha256":expected_audit_head_sha256,
            "proof_sequence":expected_proof_sequence,
            "proof_head_sha256":expected_proof_head_sha256,
            "notary_sequence":expected_notary_sequence,
            "previous_notary_sha256":expected_previous_notary_sha256,
        }
        if any(p[k]!=v or (k.endswith("sequence") and type(p[k]) is not int)
               for k,v in expectations.items()):
            return False
        if (not all(_hex(v) for v in (
            expected_bundle_sha256,expected_audit_head_sha256,
            expected_proof_head_sha256,expected_previous_notary_sha256
        )) or type(expected_notary_sequence) is not int
            or expected_notary_sequence<1):
            return False
        created=_time(p["observed_at"])
        expires=_time(p["expires_at"])
        current=_utc(now)
        if not (created<=current<expires and
                timedelta(0)<expires-created<=MAX_AGE):
            return False
        key=pinned_auditor_keys.get(expected_auditor_id)
        if not isinstance(key,bytes) or len(key)!=32:
            return False
        Ed25519PublicKey.from_public_bytes(key).verify(
            _signature(receipt["signature"]),
            DOMAIN+expected_auditor_id.encode()+b"\x00"+_canonical(p)
        )
        return True
    except (TypeError,ValueError,KeyError,AttributeError,OverflowError,
            InvalidSignature):
        return False


def initialize_notary_ledger(db:sqlite3.Connection)->None:
    if not isinstance(db,sqlite3.Connection) or db.in_transaction:
        raise ValueError("invalid database")
    db.executescript("""
    CREATE TABLE IF NOT EXISTS rio_v72_notary(
      sequence INTEGER PRIMARY KEY NOT NULL,
      bundle_sha256 TEXT UNIQUE NOT NULL,
      evidence_json TEXT NOT NULL,
      previous_sha256 TEXT NOT NULL,
      head_sha256 TEXT NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS rio_v72_no_update
      BEFORE UPDATE ON rio_v72_notary
      BEGIN SELECT RAISE(ABORT,'immutable notary record'); END;
    CREATE TRIGGER IF NOT EXISTS rio_v72_no_delete
      BEFORE DELETE ON rio_v72_notary
      BEGIN SELECT RAISE(ABORT,'immutable notary record'); END;
    """)


def _chain(db:sqlite3.Connection,keys:Mapping[str,bytes],
    auditors:tuple[str,str])->tuple[int,str,str|None]|None:
    """Revalidate original signatures and head links at signed capture times."""
    try:
        if not _roots(keys,auditors):
            return None
        rows=db.execute("""SELECT sequence,bundle_sha256,evidence_json,
             previous_sha256,head_sha256 FROM rio_v72_notary
             ORDER BY sequence""").fetchall()
        if len(rows)>MAX_RECORDS:
            return None
        previous=GENESIS
        seen=set()
        last=None
        for idx,(seq,bundle_hash,raw,prev,head) in enumerate(rows,1):
            if (type(seq) is not int or seq!=idx or prev!=previous
                or not _hex(bundle_hash) or bundle_hash in seen
                or not isinstance(raw,str) or len(raw.encode())>MAX_RECEIPT*2+1024
                or not _hex(head)):
                return None
            seen.add(bundle_hash)
            obj=json.loads(raw)
            if (not isinstance(obj,dict) or set(obj)!={
                "version","bundle_sha256","receipts","go13"
            } or raw.encode()!=_canonical(obj)
                or type(obj["version"]) is not int or obj["version"]!=1
                or obj["go13"]!="HOLD" or obj["bundle_sha256"]!=bundle_hash):
                return None
            receipts=obj["receipts"]
            if not isinstance(receipts,list) or len(receipts)!=2:
                return None
            first=receipts[0]["payload"]
            if not isinstance(first,dict):
                return None
            for name,rec in zip(auditors,receipts):
                if not isinstance(rec,dict) or not isinstance(rec.get("payload"),dict):
                    return None
                p=rec["payload"]
                if (not verify_auditor_receipt(
                    rec,pinned_auditor_keys=keys,expected_auditor_id=name,
                    expected_bundle_sha256=bundle_hash,
                    expected_audit_sequence=first["audit_sequence"],
                    expected_audit_head_sha256=first["audit_head_sha256"],
                    expected_proof_sequence=first["proof_sequence"],
                    expected_proof_head_sha256=first["proof_head_sha256"],
                    expected_notary_sequence=idx,
                    expected_previous_notary_sha256=previous,
                    now=_time(p["observed_at"])
                ) or any(p[k]!=first[k] for k in (
                    "audit_sequence","audit_head_sha256",
                    "proof_sequence","proof_head_sha256"
                ))):
                    return None
            evidence_hash=hashlib.sha256(raw.encode()).hexdigest()
            expected=hashlib.sha256(_canonical({
                "version":1,"sequence":idx,"previous_sha256":previous,
                "evidence_sha256":evidence_hash,"bundle_sha256":bundle_hash,
                "go13":"HOLD"
            })).hexdigest()
            if expected!=head:
                return None
            previous=head
            last=bundle_hash
        return len(rows),previous,last
    except (sqlite3.Error,TypeError,ValueError,KeyError,AttributeError,OverflowError):
        return None


def append_notary_receipts(db:sqlite3.Connection,*,bundle:bytes,
    receipts:Any,pinned_archive_keys:Mapping[str,bytes],
    archive_ids:tuple[str,str],pinned_auditor_keys:Mapping[str,bytes],
    expected_auditor_ids:tuple[str,str],
    audit_sequence:int,audit_head_sha256:str,
    proof_sequence:int,proof_head_sha256:str,
    independently_pinned_notary_sequence:int,
    independently_pinned_notary_head_sha256:str,
    independently_pinned_bundle_sha256:str,now:datetime)->NotaryReview:
    """Append precisely one independently signed pair using local CAS."""
    if (not isinstance(db,sqlite3.Connection) or db.in_transaction
        or not _roots(pinned_auditor_keys,expected_auditor_ids)
        or not isinstance(receipts,(tuple,list)) or len(receipts)!=2
        or type(independently_pinned_notary_sequence) is not int
        or independently_pinned_notary_sequence<0
        or not _hex(independently_pinned_notary_head_sha256)):
        return _deny("INVALID_NOTARY_INPUT")
    verified=verify_atomic_audit_bundle(
        bundle,pinned_archive_keys=pinned_archive_keys,
        expected_archive_ids=archive_ids,
        independently_pinned_audit_sequence=audit_sequence,
        independently_pinned_audit_head_sha256=audit_head_sha256,
        independently_pinned_proof_sequence=proof_sequence,
        independently_pinned_proof_head_sha256=proof_head_sha256,
        independently_pinned_bundle_sha256=independently_pinned_bundle_sha256
    )
    if verified.state==BundleState.BLOCKED:
        return _deny("INDEPENDENT_AUDIT_BUNDLE_UNVERIFIED")
    try:
        current=_utc(now)
        db.execute("BEGIN IMMEDIATE")
        chain=_chain(db,pinned_auditor_keys,expected_auditor_ids)
        if chain is None or chain[:2]!=(
            independently_pinned_notary_sequence,independently_pinned_notary_head_sha256
        ):
            db.rollback()
            return _deny("NOTARY_HEAD_CAS_OR_ROLLBACK")
        seq=chain[0]+1
        for name,receipt in zip(expected_auditor_ids,receipts):
            if not verify_auditor_receipt(
                receipt,pinned_auditor_keys=pinned_auditor_keys,
                expected_auditor_id=name,expected_bundle_sha256=independently_pinned_bundle_sha256,
                expected_audit_sequence=audit_sequence,
                expected_audit_head_sha256=audit_head_sha256,
                expected_proof_sequence=proof_sequence,
                expected_proof_head_sha256=proof_head_sha256,
                expected_notary_sequence=seq,
                expected_previous_notary_sha256=chain[1],now=current
            ):
                db.rollback()
                return _deny("AUDITOR_RECEIPT_INVALID")
        payload={"version":1,"bundle_sha256":independently_pinned_bundle_sha256,
                 "receipts":list(receipts),"go13":"HOLD"}
        raw=_canonical(payload)
        if len(raw)>MAX_RECEIPT*2+1024:
            db.rollback()
            return _deny("NOTARY_RECEIPTS_TOO_LARGE")
        head=hashlib.sha256(_canonical({
            "version":1,"sequence":seq,"previous_sha256":chain[1],
            "evidence_sha256":hashlib.sha256(raw).hexdigest(),
            "bundle_sha256":independently_pinned_bundle_sha256,"go13":"HOLD"
        })).hexdigest()
        db.execute("""INSERT INTO rio_v72_notary
            (sequence,bundle_sha256,evidence_json,previous_sha256,head_sha256)
            VALUES (?,?,?,?,?)""",(
            seq,independently_pinned_bundle_sha256,raw.decode(),chain[1],head
        ))
        if _chain(db,pinned_auditor_keys,expected_auditor_ids)!=(
            seq,head,independently_pinned_bundle_sha256
        ):
            db.rollback()
            return _deny("POSTWRITE_NOTARY_REVERIFICATION_FAILED")
        db.commit()
        return NotaryReview(NotaryState.ACKNOWLEDGED_QUARANTINED,
                           EXTERNAL_BLOCKERS,seq,head,independently_pinned_bundle_sha256)
    except (sqlite3.Error,TypeError,ValueError,KeyError,AttributeError,OverflowError):
        if db.in_transaction:
            db.rollback()
        return _deny("NOTARY_COMMIT_FAILED")


def inspect_notary_head(db:sqlite3.Connection,*,pinned_auditor_keys:Mapping[str,bytes],
    expected_auditor_ids:tuple[str,str],independently_pinned_notary_sequence:int,
    independently_pinned_notary_head_sha256:str)->NotaryReview:
    if (not isinstance(db,sqlite3.Connection) or db.in_transaction
        or type(independently_pinned_notary_sequence) is not int
        or not _hex(independently_pinned_notary_head_sha256)):
        return _deny("INVALID_NOTARY_PIN")
    try:
        db.execute("BEGIN")
        chain=_chain(db,pinned_auditor_keys,expected_auditor_ids)
        db.rollback()
        if chain is None or chain[:2]!=(
            independently_pinned_notary_sequence,independently_pinned_notary_head_sha256
        ):
            return _deny("NOTARY_HISTORY_PIN_MISMATCH")
        return NotaryReview(NotaryState.VERIFIED_INFORMATIONAL,EXTERNAL_BLOCKERS,
                            chain[0],chain[1],chain[2])
    except sqlite3.Error:
        if db.in_transaction:
            db.rollback()
        return _deny("NOTARY_READ_FAILED")


def execution_permitted(result:NotaryReview)->bool:
    return False
