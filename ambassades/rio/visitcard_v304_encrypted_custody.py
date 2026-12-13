"""RIO v30.4 encrypted portable historical custody; HOLD only.

External 256-bit key, random 96-bit nonce, authenticated canonical header.
No private key persistence, no plaintext archive writes on this path.
"""
import secrets
import sqlite3

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from visitcard_v303_historical_archive import (
    _replay, _rows, live_receipt, MAX_SEAL, MAX_ARCHIVES, MAX_ARCHIVE_BYTES,
)
from visitcard_v286_immutable_custody_handoff import MAX_WIRE_BYTES
from visitcard_v288_producer_journal import _hash
from visitcard_v173_state_transition import roster
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

MAGIC = b"PALACO-RIO-V304\x00"
KEY_DOMAIN = b"PALACO-RIO-V304-KEY\x00"
TABLE = "rio_v304_encrypted_archive"
MAX_HEADER = 2048
MAX_PACKAGE = len(MAGIC)+4+MAX_HEADER+12+4+MAX_WIRE_BYTES+MAX_SEAL+16
PASS = "VERIFIED_ENCRYPTED_HISTORICAL_CUSTODY_HOLD"
RECORDED = "ENCRYPTED_HISTORICAL_CUSTODY_RECORDED_HOLD"
ALREADY = "ENCRYPTED_HISTORICAL_CUSTODY_ALREADY_RECORDED_HOLD"


def key_pin(key):
    if type(key) is not bytes or len(key)!=32:
        raise ValueError("invalid AES-256 key")
    return _hash(KEY_DOMAIN+key)


def header(*, federation_id, incident_pin, snapshot_pin, seal_pin, key_sha256, archive_roster_pin):
    if not all(_pin(p) for p in (federation_id,incident_pin,snapshot_pin,seal_pin,
                                  key_sha256,archive_roster_pin)):
        raise ValueError("invalid custody header")
    return dict(version=1,scope="RIO-V30.4-ENCRYPTED-CUSTODY",algorithm="AES-256-GCM",
        federation_id=federation_id,incident_sha256=incident_pin,
        snapshot_sha256=snapshot_pin,seal_sha256=seal_pin,
        key_sha256=key_sha256,archive_roster_sha256=archive_roster_pin,
        go13="HOLD",authorization="DENY")


def seal(*, federation_id, snapshot_raw, expected_snapshot_sha256,
         seal_raw, expected_seal_sha256, archive_keys, archive_roster_pin,
         key, expected_key_sha256):
    """Encrypt a fully verified historical archive; return immutable bytes and digest."""
    if type(archive_keys) is not dict:
        raise ValueError("invalid archive keys")
    keys = dict(archive_keys)
    if roster(keys)!=archive_roster_pin or key_pin(key)!=expected_key_sha256:
        raise ValueError("custody key divergence")
    pin,_,_ = _replay(snapshot_raw,expected_snapshot_sha256,seal_raw,
                      expected_seal_sha256,keys,federation_id)
    h = _canonical(header(federation_id=federation_id,incident_pin=pin,
        snapshot_pin=expected_snapshot_sha256,seal_pin=expected_seal_sha256,
        key_sha256=expected_key_sha256,archive_roster_pin=archive_roster_pin))
    if len(h)>MAX_HEADER:
        raise ValueError("header capacity")
    aad = MAGIC+len(h).to_bytes(4,"big")+h
    nonce = secrets.token_bytes(12)
    plaintext = len(snapshot_raw).to_bytes(4,"big")+snapshot_raw+seal_raw
    raw = aad+nonce+AESGCM(key).encrypt(nonce,plaintext,aad)
    if len(raw)>MAX_PACKAGE:
        raise ValueError("package capacity")
    return raw,_hash(raw)


def _open(*, package_raw, expected_package_sha256, federation_id,
          expected_incident_sha256, expected_snapshot_sha256, expected_seal_sha256,
          archive_keys, archive_roster_pin, key, expected_key_sha256):
    if (type(package_raw) is not bytes or not 1<=len(package_raw)<=MAX_PACKAGE
            or not _pin(expected_package_sha256) or _hash(package_raw)!=expected_package_sha256
            or type(archive_keys) is not dict):
        raise ValueError("package pin or type")
    keys = dict(archive_keys)
    if roster(keys)!=archive_roster_pin or key_pin(key)!=expected_key_sha256:
        raise ValueError("custody key divergence")
    if not package_raw.startswith(MAGIC):
        raise ValueError("package format")
    offset=len(MAGIC)
    length=int.from_bytes(package_raw[offset:offset+4],"big")
    end=offset+4+length
    if not 1<=length<=MAX_HEADER or len(package_raw)<end+12+16+6:
        raise ValueError("invalid frame")
    h=package_raw[offset+4:end]
    expected=header(federation_id=federation_id,incident_pin=expected_incident_sha256,
        snapshot_pin=expected_snapshot_sha256,seal_pin=expected_seal_sha256,
        key_sha256=expected_key_sha256,archive_roster_pin=archive_roster_pin)
    if h!=_canonical(expected):
        raise ValueError("header divergence")
    plaintext=AESGCM(key).decrypt(package_raw[end:end+12],package_raw[end+12:],package_raw[:end])
    size=int.from_bytes(plaintext[:4],"big")
    if not 1<=size<=MAX_WIRE_BYTES or not 1<=len(plaintext)-4-size<=MAX_SEAL:
        raise ValueError("plaintext frame")
    raw,signature=plaintext[4:4+size],plaintext[4+size:]
    pin,attestation,rows=_replay(raw,expected_snapshot_sha256,signature,
                                 expected_seal_sha256,keys,federation_id)
    if pin!=expected_incident_sha256:
        raise ValueError("incident divergence")
    return pin,attestation,rows


def verify_portable(**config):
    try:
        _open(**config)
        return True,PASS
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_ENCRYPTED_HISTORICAL_CUSTODY"


def _stored(db,pin):
    rows=db.execute("SELECT package_pin,CASE WHEN length(package)<=? THEN package ELSE NULL END"
        " FROM main."+TABLE+" WHERE incident_pin=? LIMIT 2",(MAX_PACKAGE,pin)).fetchall()
    if not rows:
        return None
    if len(rows)!=1 or type(rows[0][1]) is not bytes:
        raise ValueError("invalid encrypted storage")
    return rows[0]


def record(*,db,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_ENCRYPTED_CUSTODY_RUNTIME"
    try:
        db.execute("BEGIN IMMEDIATE")
        pin,attestation,rows=_open(**config)
        if live_receipt(db,pin)!=attestation:
            raise ValueError("live receipt divergence")
        db.execute("CREATE TABLE IF NOT EXISTS main."+TABLE+
            " (incident_pin TEXT PRIMARY KEY NOT NULL,package_pin TEXT UNIQUE NOT NULL,package BLOB NOT NULL)")
        for action in ("UPDATE","DELETE"):
            db.execute("CREATE TRIGGER IF NOT EXISTS main.rio_v304_no_"+action.lower()+
                " BEFORE "+action+" ON "+TABLE+" BEGIN SELECT RAISE(ABORT,'append only'); END")
        expected=(config["expected_package_sha256"],config["package_raw"])
        stored=_stored(db,pin)
        if stored is not None:
            if stored!=expected:
                return False,"ENCRYPTED_CUSTODY_CONFLICT"
            db.commit()
            return True,ALREADY
        if _rows(db)!=rows:
            return False,"ENCRYPTED_CUSTODY_CAPTURE_DIVERGENCE"
        count,size=db.execute("SELECT count(*),coalesce(sum(length(package)),0) FROM main."+TABLE).fetchone()
        if count>=MAX_ARCHIVES or size+len(expected[1])>MAX_ARCHIVE_BYTES:
            return False,"ENCRYPTED_CUSTODY_CAPACITY"
        db.execute("INSERT INTO main."+TABLE+" VALUES(?,?,?)",(pin,*expected))
        if _stored(db,pin)!=expected:
            raise ValueError("encrypted archive readback")
        db.commit()
        return True,RECORDED
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_ENCRYPTED_HISTORICAL_CUSTODY"
    finally:
        if db.in_transaction:
            db.rollback()


def inspect(*,db,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_ENCRYPTED_CUSTODY_RUNTIME"
    try:
        db.execute("BEGIN")
        pin,attestation,_=_open(**config)
        if (_stored(db,pin)!=(config["expected_package_sha256"],config["package_raw"])
                or live_receipt(db,pin)!=attestation):
            raise ValueError("encrypted custody storage divergence")
        return True,PASS
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_ENCRYPTED_HISTORICAL_CUSTODY"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args,**kwargs):
    return False
