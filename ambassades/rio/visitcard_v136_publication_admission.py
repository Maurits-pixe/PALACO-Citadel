"""Verify publication admission in a caller-owned transaction.

Requires independent current conflict and receipt pins and a fixed trusted
acknowledgement roster. Does not confer execution authority.
"""
import json
import sqlite3
from cryptography.exceptions import InvalidSignature
from visitcard_v134_publication_conflicts import _read,verify_claim
from visitcard_v130_publication_outbox import request
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
from visitcard_v126_consumption_highwater import _hex,validate_history,MAX_RECORDS
from visitcard_v132_publication_ack import subject

def verify_admission_in_transaction(*,db,identity,highwater,admission):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"ADMISSION_RUNTIME_INVALID"
        if type(admission) is not dict or set(admission)!={"ack_keys",
                "pinned_conflict_sha256","pinned_receipt_history_sha256","checkpoint_pins"}:
            return False,"ADMISSION_CONFIGURATION_INVALID"
        keys=admission["ack_keys"]
        if (type(keys) is not dict or len(keys)!=2
            or any(type(n) is not str or not 1<=len(n)<=128 or "\x00" in n
                   or type(k) is not bytes or len(k)!=32 for n,k in keys.items())
            or len(set(keys.values()))!=2):
            return False,"ADMISSION_ACK_QUORUM_INVALID"
        hwkeys=highwater["witness_keys"]
        if set(keys)&set(hwkeys) or set(keys.values())&set(hwkeys.values()):
            return False,"ADMISSION_WITNESS_REUSE"
        if db.execute("SELECT singleton,identity FROM rio_v124_identity").fetchall()!=[(1,identity)]:
            return False,"ADMISSION_IDENTITY_MISMATCH"
        conflicts=_read(db,keys,identity)
        if _digest(conflicts)!=admission["pinned_conflict_sha256"]:
            return False,"ADMISSION_CONFLICT_PIN_MISMATCH"
        if conflicts:
            return False,"AUTHENTIC_PUBLICATION_CONFLICT_QUARANTINED"
        history=highwater["history"]
        validate_history(history)
        pins=admission["checkpoint_pins"]
        if (type(pins) is not list or len(pins)!=len(history)+1
            or any(not _hex(p) for p in pins)
            or len(set(pins))!=len(pins)
            or pins[-1]!=highwater["pinned_checkpoint_sha256"]):
            return False,"ADMISSION_CHECKPOINT_CHAIN_INVALID"
        for table in ("rio_v130_publications","rio_v132_ack"):
            rows=db.execute("SELECT sequence FROM "+table+" ORDER BY sequence LIMIT ?",
                (MAX_RECORDS+1,)).fetchall()
            if rows!=[(i,) for i in range(1,len(history)+1)]:
                return False,"ADMISSION_PUBLICATION_HISTORY_INCOMPLETE"
        receipt_history=[]
        for i in range(1,len(history)+1):
            intent=request(identity,pins[i-1],history[:i-1],history[:i])
            pin=_digest(intent)
            out=db.execute("SELECT request_sha256,request_json FROM rio_v130_publications WHERE sequence=?",(i,)).fetchone()
            if out!=(pin,_canonical(intent).decode()):
                return False,"ADMISSION_OUTBOX_DIVERGENCE"
            row=db.execute("SELECT request_sha256,ack_sha256,ack_json FROM rio_v132_ack WHERE sequence=?",(i,)).fetchone()
            if row is None or row[0]!=pin or not _hex(row[1]) or type(row[2]) is not str or len(row[2])>16384:
                return False,"ADMISSION_ACK_ROW_INVALID"
            envelope=json.loads(row[2])
            payload=verify_claim(envelope,keys,identity)
            if (_canonical(envelope).decode()!=row[2] or _digest(envelope)!=row[1]
                or _canonical(payload)!=_canonical(subject(intent,pins[i]))):
                return False,"ADMISSION_ACK_DIVERGENCE"
            receipt_history.append(row[1])
        if _digest(receipt_history)!=admission["pinned_receipt_history_sha256"]:
            return False,"ADMISSION_RECEIPT_HISTORY_PIN_MISMATCH"
        return True,"PUBLICATION_ADMISSION_VERIFIED_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,InvalidSignature):
        return False,"INVALID_PUBLICATION_ADMISSION"

def execution_permitted(*args,**kwargs):
    return False
