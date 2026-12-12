"""Draft admission marker; external current trust anchors remain mandatory."""
import sqlite3
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from visitcard_v73_auditor_succession import _sig
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
from visitcard_v126_consumption_highwater import _hex

DOMAIN=b"PALACO-RIO-V139-ADMISSION-MARKER\x00"
SCOPE="RIO-VISITCARD-V13.9-ADMISSION-REQUIRED"
TABLES={"rio_v124_identity","rio_v124_consumed","rio_v130_publications",
        "rio_v132_ack","rio_v134_conflicts"}

def subject(identity):
    if not _hex(identity):
        raise ValueError("invalid identity")
    return {"version":1,"scope":SCOPE,"registry_identity":identity,
            "minimum_admission_version":"13.6","go13":"HOLD"}

def _validate(identity,marker,keys,pin):
    expected=subject(identity)
    if (type(marker) is not dict or set(marker)!={"payload","signatures"}
        or _canonical(marker["payload"])!=_canonical(expected)
        or _digest(marker)!=pin or type(keys) is not dict or len(keys)!=2
        or any(type(n) is not str or not 1<=len(n)<=128 or "\x00" in n
               or type(k) is not bytes or len(k)!=32 for n,k in keys.items())
        or len(set(keys.values()))!=2 or type(marker["signatures"]) is not dict
        or set(marker["signatures"])!=set(keys)):
        raise ValueError("invalid marker")
    for name,key in keys.items():
        Ed25519PublicKey.from_public_bytes(key).verify(
            _sig(marker["signatures"][name]),
            DOMAIN+name.encode()+b"\x00"+_canonical(expected))
    return (1,identity,pin,_canonical(marker).decode())

def _schema(db,identity):
    tables={r[0] for r in db.execute("SELECT name FROM main.sqlite_schema WHERE type='table'")}
    return (TABLES<=tables and
        db.execute("SELECT singleton,identity FROM main.rio_v124_identity").fetchall()==[(1,identity)])

def activate(*,db,identity,marker,keys,pin):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"MARKER_RUNTIME_INVALID"
        expected=_validate(identity,marker,keys,pin)
        db.execute("BEGIN IMMEDIATE")
        try:
            if not _schema(db,identity):
                return False,"MARKER_PREREQUISITES_INVALID"
            if db.execute("SELECT 1 FROM main.sqlite_schema WHERE lower(name)='rio_v136_admission_required'").fetchone():
                rows=db.execute("SELECT singleton,identity,marker_sha256,marker_json FROM main.rio_v136_admission_required LIMIT 2").fetchall()
                return (True,"MARKER_ALREADY_ACTIVE_HOLD") if rows==[expected] else (False,"MARKER_DIVERGENCE")
            db.execute("""CREATE TABLE main.rio_v136_admission_required (
                singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                identity TEXT NOT NULL,marker_sha256 TEXT NOT NULL,marker_json TEXT NOT NULL)""")
            db.execute("INSERT INTO main.rio_v136_admission_required VALUES (?,?,?,?)",expected)
            for action in ("UPDATE","DELETE"):
                db.execute(f"""CREATE TRIGGER main.rio_v139_no_{action.lower()}
                    BEFORE {action} ON rio_v136_admission_required
                    BEGIN SELECT RAISE(ABORT,'immutable admission marker'); END""")
            if db.execute("SELECT * FROM main.rio_v136_admission_required LIMIT 2").fetchall()!=[expected]:
                return False,"MARKER_READBACK_MISMATCH"
            db.commit()
            return True,"MARKER_ACTIVATED_HOLD"
        finally:
            if db.in_transaction:
                db.rollback()
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,OverflowError,
            RecursionError,InvalidSignature):
        return False,"INVALID_ADMISSION_MARKER"

def inspect(*,db,identity,marker,keys,pin):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"MARKER_RUNTIME_INVALID"
        expected=_validate(identity,marker,keys,pin)
        db.execute("BEGIN")
        try:
            if not _schema(db,identity):
                return False,"MARKER_PREREQUISITES_INVALID"
            if db.execute("SELECT * FROM main.rio_v136_admission_required LIMIT 2").fetchall()!=[expected]:
                return False,"MARKER_DIVERGENCE"
            return True,"VERIFIED_ADMISSION_MARKER_HOLD"
        finally:
            db.rollback()
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,OverflowError,
            RecursionError,InvalidSignature):
        return False,"INVALID_ADMISSION_MARKER"

def execution_permitted(*args,**kwargs):
    return False
