"""RIO v30.5 encrypted archive ledger and historical key custody.

The caller supplies externally authenticated pins and retained high entropy
AES keys. Signed lifecycle events authorize bindings in this audit model,
not encryption in the legacy v30.4 writer. No execution permission.
"""
import sqlite3

from cryptography.exceptions import InvalidTag
from visitcard_v304_encrypted_custody import (
    TABLE, MAX_PACKAGE, MAGIC, _open, _stored, key_pin,
)
from visitcard_v303_historical_archive import (
    MAX_ARCHIVES, MAX_ARCHIVE_BYTES, RECEIPTS, live_receipt,
)
from visitcard_v288_producer_journal import _hash, ZERO
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

DOMAIN = b"PALACO-RIO-V305-KEY-CUSTODY-EVENT\x00"
CHECKPOINT_DOMAIN = b"PALACO-RIO-V305-ENCRYPTED-ARCHIVE-CHECKPOINT\x00"
SET_DOMAIN = b"PALACO-RIO-V305-ENCRYPTED-ARCHIVE-SET\x00"
MAX_EVENTS = 3 * MAX_ARCHIVES
MAX_EVENT_BYTES = 8192
PASS = "VERIFIED_ENCRYPTED_ARCHIVE_LEDGER_INFORMATIONAL_HOLD"


def subject(*, federation_id, sequence, previous_pin, action, key_sha256,
            custody_keys, archive_roster_pin, binding=None):
    if (not all(_pin(p) for p in (federation_id,previous_pin,key_sha256,archive_roster_pin))
            or type(sequence) is not int or not 1<=sequence<=MAX_EVENTS
            or (sequence==1)!=(previous_pin==ZERO)
            or type(action) is not str or action not in ("ACTIVATE","BIND","RETIRE")):
        raise ValueError("invalid key custody event")
    if action=="BIND":
        if (type(binding) is not dict or set(binding)!={"incident_sha256","package_sha256",
                "snapshot_sha256","seal_sha256"} or not all(_pin(p) for p in binding.values())):
            raise ValueError("invalid archive binding")
    elif binding is not None:
        raise ValueError("unexpected archive binding")
    return dict(version=1,scope="RIO-V30.5-KEY-CUSTODY-EVENT",
        federation_id=federation_id,sequence=sequence,previous_sha256=previous_pin,
        action=action,key_sha256=key_sha256,binding=binding,
        custody_roster_sha256=roster(custody_keys),archive_roster_sha256=archive_roster_pin,
        go13="HOLD",authorization="DENY")


def set_pin(bindings):
    """Canonical commitment to every incident and its exact original package."""
    if type(bindings) is not dict or len(bindings)>MAX_ARCHIVES:
        raise ValueError("invalid binding set")
    entries=[]
    for incident, binding in sorted(bindings.items()):
        if (not _pin(incident) or type(binding) is not dict or
                set(binding)!={"incident_sha256","package_sha256","snapshot_sha256",
                               "seal_sha256","key_sha256"}
                or binding["incident_sha256"]!=incident
                or not all(_pin(p) for p in binding.values())):
            raise ValueError("invalid binding")
        entries.append(binding)
    return _hash(SET_DOMAIN+_canonical(entries))


def checkpoint_subject(*, federation_id, count, head, minimum_count, trusted_prefix_head,
                       bindings, active_key, custody_keys, archive_roster_pin):
    if (not all(_pin(p) for p in (federation_id,head,trusted_prefix_head,archive_roster_pin))
            or type(count) is not int or type(minimum_count) is not int
            or not 1<=minimum_count<=count<=MAX_EVENTS
            or (count==minimum_count and head!=trusted_prefix_head)
            or (active_key is not None and not _pin(active_key))):
        raise ValueError("invalid custody checkpoint")
    return dict(version=1,scope="RIO-V30.5-ENCRYPTED-ARCHIVE-CHECKPOINT",
        federation_id=federation_id,count=count,head_sha256=head,
        minimum_count=minimum_count,trusted_prefix_sha256=trusted_prefix_head,
        archive_count=len(bindings),archive_set_sha256=set_pin(bindings),
        active_key_sha256=active_key,custody_roster_sha256=roster(custody_keys),
        archive_roster_sha256=archive_roster_pin,go13="HOLD",authorization="DENY")


def replay(*, federation_id, events, expected_count, expected_head, minimum_count,
           trusted_prefix_head, custody_keys, custody_roster_pin, archive_keys,
           archive_roster_pin):
    if (not all(_pin(p) for p in (federation_id,expected_head,trusted_prefix_head,
                                  custody_roster_pin,archive_roster_pin))
            or type(events) is not tuple or type(expected_count) is not int
            or type(minimum_count) is not int
            or not 1<=minimum_count<=expected_count<=MAX_EVENTS
            or len(events)!=expected_count or roster(custody_keys)!=custody_roster_pin
            or roster(archive_keys)!=archive_roster_pin):
        raise ValueError("invalid custody anchors")
    if (set(custody_keys)&set(archive_keys)
            or set(custody_keys.values())&set(archive_keys.values())):
        raise ValueError("custody and archive witness reuse")
    active=None
    seen,packages=set(),set()
    bindings={}
    head=ZERO
    for sequence,raw in enumerate(events,1):
        envelope=_envelope(raw,MAX_EVENT_BYTES)
        p=envelope["payload"]
        expected=subject(federation_id=federation_id,sequence=sequence,previous_pin=head,
            action=p["action"],key_sha256=p["key_sha256"],binding=p["binding"],
            custody_keys=custody_keys,archive_roster_pin=archive_roster_pin)
        pin=_hash(raw)
        verify_envelope(envelope,pin,custody_keys,DOMAIN,expected)
        key=p["key_sha256"]
        if p["action"]=="ACTIVATE":
            if active is not None or key in seen:
                raise ValueError("active key or retired key reuse")
            seen.add(key)
            active=key
        elif p["action"]=="RETIRE":
            if active!=key:
                raise ValueError("retirement of non-active key")
            active=None
        else:
            binding=p["binding"]
            incident,package=binding["incident_sha256"],binding["package_sha256"]
            if (active!=key or incident in bindings or package in packages
                    or len(bindings)>=MAX_ARCHIVES):
                raise ValueError("inactive key or duplicate binding")
            bindings[incident]=dict(binding,key_sha256=key)
            packages.add(package)
        head=pin
        if sequence==minimum_count and head!=trusted_prefix_head:
            raise ValueError("custody prefix divergence")
    if head!=expected_head:
        raise ValueError("custody head divergence")
    return bindings,active


def _count(db,table):
    objects=db.execute("SELECT type FROM main.sqlite_master WHERE name=?",(table,)).fetchall()
    if not objects:
        return 0
    if objects!=[("table",)]:
        raise ValueError("invalid custody storage")
    return db.execute("SELECT count(*) FROM main."+table).fetchone()[0]


def verify_in_transaction(*, db, federation_id, events, expected_count, expected_head,
        minimum_count, trusted_prefix_head, custody_keys, custody_roster_pin,
        archive_keys, archive_roster_pin, decryption_keys, checkpoint_raw,
        expected_checkpoint_sha256, expected_set_sha256):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"INVALID_ENCRYPTED_LEDGER_RUNTIME"
        if (type(custody_keys) is not dict or type(archive_keys) is not dict
                or type(decryption_keys) is not dict or len(decryption_keys)>MAX_ARCHIVES
                or not _pin(expected_checkpoint_sha256) or not _pin(expected_set_sha256)):
            return False,"INVALID_ENCRYPTED_LEDGER"
        ck,ak,dk=dict(custody_keys),dict(archive_keys),dict(decryption_keys)
        bindings,active=replay(federation_id=federation_id,events=events,
            expected_count=expected_count,expected_head=expected_head,minimum_count=minimum_count,
            trusted_prefix_head=trusted_prefix_head,custody_keys=ck,
            custody_roster_pin=custody_roster_pin,archive_keys=ak,archive_roster_pin=archive_roster_pin)
        if set_pin(bindings)!=expected_set_sha256:
            return False,"ENCRYPTED_LEDGER_SET_DIVERGENCE"
        expected=checkpoint_subject(federation_id=federation_id,count=expected_count,
            head=expected_head,minimum_count=minimum_count,trusted_prefix_head=trusted_prefix_head,
            bindings=bindings,active_key=active,custody_keys=ck,archive_roster_pin=archive_roster_pin)
        verify_envelope(_envelope(checkpoint_raw,MAX_EVENT_BYTES),expected_checkpoint_sha256,
                        ck,CHECKPOINT_DOMAIN,expected)
        required={b["key_sha256"] for b in bindings.values()}
        if set(dk)!=required or any(key_pin(k)!=p for p,k in dk.items()):
            return False,"ENCRYPTED_LEDGER_HISTORICAL_KEY_DIVERGENCE"
        if _count(db,TABLE)!=len(bindings) or _count(db,RECEIPTS)!=len(bindings):
            return False,"ENCRYPTED_LEDGER_STORAGE_COUNT_DIVERGENCE"
        total=0
        nonces=set()
        for incident,b in sorted(bindings.items()):
            stored=_stored(db,incident)
            if stored is None or stored[0]!=b["package_sha256"]:
                return False,"ENCRYPTED_LEDGER_PACKAGE_DIVERGENCE"
            raw=stored[1]
            total+=len(raw)
            if total>MAX_ARCHIVE_BYTES or len(raw)>MAX_PACKAGE:
                raise ValueError("archive byte budget")
            pin,attestation,_=_open(package_raw=raw,expected_package_sha256=b["package_sha256"],
                federation_id=federation_id,expected_incident_sha256=incident,
                expected_snapshot_sha256=b["snapshot_sha256"],expected_seal_sha256=b["seal_sha256"],
                archive_keys=ak,archive_roster_pin=archive_roster_pin,key=dk[b["key_sha256"]],
                expected_key_sha256=b["key_sha256"])
            if pin!=incident or live_receipt(db,pin)!=attestation:
                return False,"ENCRYPTED_LEDGER_RECEIPT_DIVERGENCE"
            offset=len(MAGIC)
            end=offset+4+int.from_bytes(raw[offset:offset+4],"big")
            nonce=(b["key_sha256"],raw[end:end+12])
            if nonce in nonces:
                return False,"ENCRYPTED_LEDGER_NONCE_REUSE"
            nonces.add(nonce)
        return True,PASS
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_ENCRYPTED_LEDGER"


def inspect(*,db,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_ENCRYPTED_LEDGER_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db,**config)
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_ENCRYPTED_LEDGER"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args,**kwargs):
    return False
