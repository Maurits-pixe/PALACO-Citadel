"""RIO v30.6 independently attested re-encryption candidate; HOLD only.

Preserve original ciphertext and signed history. New ciphertext is an
additional historical copy, not a replacement or a key destruction order.
"""
import sqlite3

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from visitcard_v305_encrypted_archive_ledger import (
    replay, verify_in_transaction as verify_ledger, PASS as LEDGER_PASS,
)
from visitcard_v304_encrypted_custody import MAGIC, MAX_PACKAGE, _open, _stored, key_pin
from visitcard_v303_historical_archive import (
    _unpack, _restore, _archive_separation, live_receipt, MAX_ARCHIVES, MAX_ARCHIVE_BYTES,
)
from visitcard_v288_producer_journal import _hash
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS

DOMAIN=b"PALACO-RIO-V306-INDEPENDENT-KEY-ROTATION\x00"
TABLE="rio_v306_rotation_receipts"
MAX_PROOF=8192
PASS="VERIFIED_KEY_ROTATION_CANDIDATE_HOLD"
RECORDED="KEY_ROTATION_CANDIDATE_RECORDED_HOLD"
ALREADY="KEY_ROTATION_CANDIDATE_ALREADY_RECORDED_HOLD"
REPLAY_FIELDS=("federation_id","events","expected_count","expected_head","minimum_count",
               "trusted_prefix_head","custody_keys","custody_roster_pin","archive_keys",
               "archive_roster_pin")


def subject(*, federation_id, binding, new_key_pin, new_package_pin,
            ledger_head, checkpoint_pin, ledger_set_pin, attestation_pin,
            recovery_keys):
    if (type(binding) is not dict or set(binding)!={"incident_sha256","package_sha256",
            "snapshot_sha256","seal_sha256","key_sha256"}
            or not all(_pin(p) for p in (*binding.values(),federation_id,new_key_pin,
                new_package_pin,ledger_head,checkpoint_pin,ledger_set_pin,attestation_pin))
            or new_key_pin==binding["key_sha256"] or new_package_pin==binding["package_sha256"]):
        raise ValueError("invalid rotation")
    return dict(version=1,scope="RIO-V30.6-INDEPENDENT-KEY-ROTATION",
        federation_id=federation_id,original=dict(binding),
        new_key_sha256=new_key_pin,new_package_sha256=new_package_pin,
        ledger_head_sha256=ledger_head,ledger_checkpoint_sha256=checkpoint_pin,
        ledger_set_sha256=ledger_set_pin,attestation_sha256=attestation_pin,
        recovery_roster_sha256=roster(recovery_keys),
        disposition="ADDITIONAL_HISTORICAL_COPY",go13="HOLD",authorization="DENY")


def _frame(raw):
    # Only called after v30.4 authentication and bounded framing.
    start=len(MAGIC)
    end=start+4+int.from_bytes(raw[start:start+4],"big")
    return end,raw[end:end+12]


def _verified(db, *, ledger, incident_pin, new_package_raw, new_package_pin,
              new_key, recovery_keys, recovery_roster_pin, proof_raw, proof_pin):
    if (type(ledger) is not dict or "db" in ledger or type(recovery_keys) is not dict
            or not all(_pin(p) for p in (incident_pin,new_package_pin,recovery_roster_pin,proof_pin))
            or roster(recovery_keys)!=recovery_roster_pin):
        raise ValueError("invalid rotation config")
    ledger=dict(ledger)
    keys=dict(recovery_keys)
    for field in ("custody_keys","archive_keys","decryption_keys"):
        if type(ledger[field]) is not dict:
            raise ValueError("invalid ledger keys")
        ledger[field]=dict(ledger[field])
    for field in ("custody_keys","archive_keys"):
        group=ledger[field]
        if set(keys)&set(group) or set(keys.values())&set(group.values()):
            raise ValueError("recovery witness reuse")
    result=verify_ledger(db=db,**ledger)
    if type(result) is not tuple or result!=(True,LEDGER_PASS) or result[0] is not True:
        raise ValueError("source ledger refused")
    bindings,active=replay(**{k:ledger[k] for k in REPLAY_FIELDS})
    binding=bindings[incident_pin]
    new_pin=key_pin(new_key)
    if active!=new_pin or new_pin==binding["key_sha256"]:
        raise ValueError("new key not active or original key not retired")
    old_raw=_stored(db,incident_pin)[1]
    old_key=ledger["decryption_keys"][binding["key_sha256"]]
    common=dict(federation_id=ledger["federation_id"],expected_incident_sha256=incident_pin,
        expected_snapshot_sha256=binding["snapshot_sha256"],expected_seal_sha256=binding["seal_sha256"],
        archive_keys=ledger["archive_keys"],archive_roster_pin=ledger["archive_roster_pin"])
    old=_open(**common,package_raw=old_raw,expected_package_sha256=binding["package_sha256"],
              key=old_key,expected_key_sha256=binding["key_sha256"])
    new=_open(**common,package_raw=new_package_raw,expected_package_sha256=new_package_pin,
              key=new_key,expected_key_sha256=new_pin)
    if old!=new or live_receipt(db,incident_pin)!=new[1]:
        raise ValueError("historical evidence divergence")
    # Recheck recovery witness separation against all original historical
    # local roles, not just the two top-level archive and custody pairs.
    end,nonce=_frame(old_raw)
    plaintext=AESGCM(old_key).decrypt(nonce,old_raw[end+12:],old_raw[:end])
    size=int.from_bytes(plaintext[:4],"big")
    config,rows=_unpack(plaintext[4:4+size],binding["snapshot_sha256"])
    historical=sqlite3.connect(":memory:",isolation_level=None)
    try:
        historical.execute("BEGIN")
        _restore(historical,rows)
        _archive_separation(historical,config,keys)
    finally:
        historical.close()
    _,new_nonce=_frame(new_package_raw)
    for other,b in bindings.items():
        if b["key_sha256"]==new_pin and _frame(_stored(db,other)[1])[1]==new_nonce:
            raise ValueError("nonce reuse in original ledger")
    expected=subject(federation_id=ledger["federation_id"],binding=binding,
        new_key_pin=new_pin,new_package_pin=new_package_pin,ledger_head=ledger["expected_head"],
        checkpoint_pin=ledger["expected_checkpoint_sha256"],ledger_set_pin=ledger["expected_set_sha256"],
        attestation_pin=_hash(new[1]),recovery_keys=keys)
    verify_envelope(_envelope(proof_raw,MAX_PROOF),proof_pin,keys,DOMAIN,expected)
    return (new_pin,new_nonce,new_package_pin,proof_pin,new_package_raw,proof_raw)


def _row(db,pin):
    rows=db.execute("SELECT key_pin,nonce,package_pin,proof_pin,"
        "CASE WHEN length(package)<=? THEN package ELSE NULL END,"
        "CASE WHEN length(proof)<=8192 THEN proof ELSE NULL END FROM main."+TABLE+
        " WHERE incident_pin=? LIMIT 2",(MAX_PACKAGE,pin)).fetchall()
    if not rows:
        return None
    if len(rows)!=1:
        raise ValueError("duplicate rotation")
    return rows[0]


def record(*,db,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_KEY_ROTATION_RUNTIME"
    try:
        db.execute("BEGIN IMMEDIATE")
        expected=_verified(db,**config)
        pin=config["incident_pin"]
        db.execute("CREATE TABLE IF NOT EXISTS main."+TABLE+
            " (incident_pin TEXT PRIMARY KEY NOT NULL,key_pin TEXT NOT NULL,"
            "nonce BLOB NOT NULL,package_pin TEXT UNIQUE NOT NULL,proof_pin TEXT NOT NULL,"
            "package BLOB NOT NULL,proof BLOB NOT NULL,UNIQUE(key_pin,nonce))")
        for action in ("UPDATE","DELETE"):
            db.execute("CREATE TRIGGER IF NOT EXISTS main.rio_v306_no_"+action.lower()+
                " BEFORE "+action+" ON "+TABLE+" BEGIN SELECT RAISE(ABORT,'append only'); END")
        stored=_row(db,pin)
        if stored is not None:
            if stored!=expected:
                return False,"KEY_ROTATION_CANDIDATE_CONFLICT"
            db.commit()
            return True,ALREADY
        count,size=db.execute("SELECT count(*),coalesce(sum(length(package)+length(proof)),0)"
                              " FROM main."+TABLE).fetchone()
        if count>=MAX_ARCHIVES or size+len(expected[-2])+len(expected[-1])>MAX_ARCHIVE_BYTES:
            return False,"KEY_ROTATION_CAPACITY"
        db.execute("INSERT INTO main."+TABLE+" VALUES(?,?,?,?,?,?,?)",(pin,*expected))
        if _row(db,pin)!=expected:
            raise ValueError("rotation readback")
        db.commit()
        return True,RECORDED
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_KEY_ROTATION_CANDIDATE"
    finally:
        if db.in_transaction:
            db.rollback()


def inspect(*,db,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_KEY_ROTATION_RUNTIME"
    try:
        db.execute("BEGIN")
        if _row(db,config["incident_pin"])!=_verified(db,**config):
            return False,"KEY_ROTATION_STORAGE_DIVERGENCE"
        return True,PASS
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_KEY_ROTATION_CANDIDATE"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args,**kwargs):
    return False
