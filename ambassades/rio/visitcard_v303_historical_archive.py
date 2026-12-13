"""RIO v30.3 immutable historical reconciliation archive. HOLD only.

Capture only fixed verifier tables and bounded public evidence. Replay
in a fresh private SQLite database, never restore the live database.
"""
import json
import sqlite3

from visitcard_v302_reconciliation_attestation import (
    _verified, _stored as live_receipt, TABLE as RECEIPTS,
)
from visitcard_v288_producer_journal import TABLE as JOURNAL, _hash, _history
from visitcard_v290_publication_recovery import TABLE as PUBLICATIONS
from visitcard_v296_constitutional_readiness import TABLE as QUARANTINE
from visitcard_v300_federation_integrity import TABLE as INCIDENTS
from visitcard_v286_immutable_custody_handoff import create_handoff, _decode, MAX_WIRE_BYTES
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v272_checkpoint_witness_succession import decoded
from visitcard_v291_publication_history import _envelope
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

TABLE = "rio_v303_reconciliation_archive"
DOMAIN = b"PALACO-RIO-V303-HISTORICAL-SNAPSHOT\x00"
LEDGER_DOMAIN = b"PALACO-RIO-V303-ARCHIVE-LEDGER\x00"
SET_DOMAIN = b"PALACO-RIO-V303-ARCHIVE-SET\x00"
MAX_ARCHIVES = 64
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_CAPTURE_BYTES = 6 * 1024 * 1024
MAX_SEAL = 8192
CHUNK = 65536
PASS = "VERIFIED_HISTORICAL_RECONCILIATION_ARCHIVE_HOLD"
RECORDED = "HISTORICAL_RECONCILIATION_ARCHIVE_RECORDED_HOLD"
ALREADY = "HISTORICAL_RECONCILIATION_ARCHIVE_ALREADY_RECORDED_HOLD"
SPECS = (
    (JOURNAL, "seq INTEGER PRIMARY KEY, previous TEXT, event BLOB, pin TEXT",
     "seq,previous,CASE WHEN length(event)<=8192 THEN event ELSE NULL END,pin", "seq", 512, 4),
    (PUBLICATIONS, "previous_pin TEXT PRIMARY KEY,current_pin TEXT,receipt_pin TEXT,receipt BLOB",
     "previous_pin,current_pin,receipt_pin,CASE WHEN length(receipt)<=8192 THEN receipt ELSE NULL END",
     "previous_pin", 64, 4),
    (QUARANTINE, "pin TEXT PRIMARY KEY,report BLOB",
     "pin,CASE WHEN length(report)<=8192 THEN report ELSE NULL END", "pin", 512, 2),
    (INCIDENTS, "pin TEXT PRIMARY KEY,evidence BLOB",
     "pin,CASE WHEN length(evidence)<=65536 THEN evidence ELSE NULL END", "pin", 512, 2),
)


def _rows(db):
    if not db.in_transaction:
        raise ValueError("snapshot runtime")
    result = {}
    total = 0
    for table, _, projection, order, limit, width in SPECS:
        objects = db.execute("SELECT type FROM main.sqlite_master WHERE name=?",(table,)).fetchall()
        if not objects:
            result[table] = None
            continue
        if objects != [("table",)]:
            raise ValueError("invalid snapshot source")
        rows = []
        cursor = db.execute("SELECT "+projection+" FROM main."+table+
                            " ORDER BY "+order+" LIMIT ?",(limit+1,))
        for row in cursor:
            if len(rows) >= limit or len(row) != width:
                raise ValueError("snapshot row budget")
            for value in row:
                if type(value) not in (str,bytes,int):
                    raise ValueError("invalid snapshot value")
                total += len(value) if type(value) in (str,bytes) else 32
                if total > MAX_CAPTURE_BYTES:
                    raise ValueError("snapshot data budget")
            rows.append(tuple(row))
        result[table] = tuple(rows)
    return result


def _pack(config, rows):
    # The v28.6 wire format has a 64 KiB individual byte-string bound.
    # Split the one potentially larger readiness wire into exact chunks.
    config = dict(config)
    current = dict(config["current"])
    raw = current.pop("evidence_raw")
    if type(raw) is not bytes or not 1 <= len(raw) <= MAX_CAPTURE_BYTES:
        raise ValueError("snapshot evidence budget")
    current["evidence_chunks"] = tuple(raw[i:i+CHUNK] for i in range(0,len(raw),CHUNK))
    config["current"] = current
    return create_handoff(dict(version=1, config=config, rows=rows))


def _unpack(raw, pin):
    if (type(raw) is not bytes or not 1 <= len(raw) <= MAX_WIRE_BYTES
            or not _pin(pin) or _hash(raw) != pin):
        raise ValueError("snapshot pin")
    obj = _decode(raw)
    if (type(obj) is not dict or set(obj) != {"version","config","rows"}
            or type(obj["version"]) is not int or obj["version"] != 1
            or type(obj["config"]) is not dict or type(obj["rows"]) is not dict):
        raise ValueError("snapshot shape")
    config, rows = obj["config"], obj["rows"]
    if "db" in config or set(rows) != {s[0] for s in SPECS}:
        raise ValueError("snapshot scope")
    chunks = config["current"].pop("evidence_chunks")
    if (type(chunks) is not tuple or not chunks
            or any(type(c) is not bytes or not 1 <= len(c) <= CHUNK for c in chunks)
            or any(len(c)!=CHUNK for c in chunks[:-1])
            or sum(map(len,chunks)) > MAX_CAPTURE_BYTES
            or "evidence_raw" in config["current"]):
        raise ValueError("snapshot chunks")
    config["current"]["evidence_raw"] = b"".join(chunks)
    return config, rows


def _restore(db, rows):
    # No DDL, table names or SQL are loaded from the package.
    total = 0
    for table, schema, _, _, limit, width in SPECS:
        values = rows[table]
        if values is None:
            continue
        if type(values) is not tuple or len(values)>limit:
            raise ValueError("invalid historical rows")
        db.execute("CREATE TABLE main."+table+" ("+schema+")")
        for row in values:
            if (type(row) is not tuple or len(row)!=width
                    or any(type(v) not in (str,bytes,int) for v in row)):
                raise ValueError("invalid historical row")
            total += sum(len(v) if type(v) in (str,bytes) else 32 for v in row)
            if total>MAX_CAPTURE_BYTES:
                raise ValueError("historical data budget")
            db.execute("INSERT INTO main."+table+" VALUES("+",".join("?" for _ in row)+")",row)
    if _rows(db) != rows:
        raise ValueError("historical readback divergence")


def subject(*, federation_id, incident_pin, snapshot_pin, attestation_pin, archive_keys):
    if not all(_pin(p) for p in (federation_id,incident_pin,snapshot_pin,attestation_pin)):
        raise ValueError("invalid archive subject")
    return dict(version=1,scope="RIO-V30.3-HISTORICAL-SNAPSHOT",
        federation_id=federation_id,incident_sha256=incident_pin,
        snapshot_sha256=snapshot_pin,attestation_sha256=attestation_pin,
        archive_roster_sha256=roster(archive_keys),disposition="HISTORICAL_ONLY",
        go13="HOLD",authorization="DENY")


def _archive_separation(db, config, keys):
    current = config["current"]
    private = _decode(current["evidence_raw"])
    groups = [config["attestor_keys"],config["anchors"]["anchor_keys"]]
    groups.extend(current[f] for f in ("federation_keys","registry_keys","observer_a_keys",
                                        "observer_b_keys","reviewer_keys"))
    groups.extend(private[f] for f in ("checkpoint_keys","initial_publisher_keys",
                                      "recovery_keys","constitution_keys","governance_keys"))
    for field in ("rotations","authority_rotations","root_rotations"):
        for raw in private[field]:
            groups.append(decoded(json.loads(raw)["incoming"]["payload"]["new_roster"]))
    names, public = set(keys), set(keys.values())
    if any(names & set(g) or public & set(g.values()) for g in groups):
        raise ValueError("archive witness reuse")
    state = _history(db,private["producer_id"],private["registry_identity"])
    if any(_hash(k) in state["revoked"] | {state["policy"]["key_sha256"]} for k in public):
        raise ValueError("archive producer reuse")


def _replay(raw, pin, seal, seal_pin, keys, federation_id):
    config, rows = _unpack(raw,pin)
    if config["current"]["federation_id"] != federation_id:
        raise ValueError("archive federation divergence")
    historical = sqlite3.connect(":memory:",isolation_level=None)
    try:
        historical.execute("BEGIN")
        _restore(historical,rows)
        incident_pin, attestation = _verified(historical,**config)
        _archive_separation(historical,config,keys)
        expected = subject(federation_id=federation_id,incident_pin=incident_pin,
            snapshot_pin=pin,attestation_pin=_hash(attestation),archive_keys=keys)
        verify_envelope(_envelope(seal,MAX_SEAL),seal_pin,keys,DOMAIN,expected)
        return incident_pin,attestation,rows
    finally:
        historical.close()


def prepare(*, db, **config):
    """Read-only capture; caller must sign and independently pin exact bytes."""
    if type(db) is not sqlite3.Connection or db.in_transaction:
        raise ValueError("invalid archive runtime")
    try:
        db.execute("BEGIN")
        pin, attestation = _verified(db,**config)
        if live_receipt(db,pin) != attestation:
            raise ValueError("missing prior reconciliation receipt")
        return _pack(config,_rows(db))
    finally:
        if db.in_transaction:
            db.rollback()


def _archive_row(db, incident_pin):
    rows = db.execute("SELECT snapshot_pin,seal_pin,"
        "CASE WHEN length(snapshot)<=16777216 THEN snapshot ELSE NULL END,"
        "CASE WHEN length(seal)<=8192 THEN seal ELSE NULL END FROM main."+TABLE+
        " WHERE incident_pin=? LIMIT 2",(incident_pin,)).fetchall()
    if not rows:
        return None
    if len(rows)!=1:
        raise ValueError("duplicate archive")
    return rows[0]


def record(*, db, federation_id, snapshot_raw, expected_snapshot_sha256,
           seal_raw, expected_seal_sha256, archive_keys, archive_roster_pin):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_HISTORICAL_ARCHIVE_RUNTIME"
    try:
        if type(archive_keys) is not dict:
            raise ValueError("invalid archive roster")
        keys = dict(archive_keys)
        if roster(keys)!=archive_roster_pin:
            raise ValueError("archive roster divergence")
        db.execute("BEGIN IMMEDIATE")
        pin, attestation, rows = _replay(snapshot_raw,expected_snapshot_sha256,
            seal_raw,expected_seal_sha256,keys,federation_id)
        if live_receipt(db,pin)!=attestation:
            raise ValueError("live receipt divergence")
        db.execute("CREATE TABLE IF NOT EXISTS main."+TABLE+
            " (incident_pin TEXT PRIMARY KEY NOT NULL,snapshot_pin TEXT NOT NULL,"
            "seal_pin TEXT NOT NULL,snapshot BLOB NOT NULL,seal BLOB NOT NULL)")
        for action in ("UPDATE","DELETE"):
            db.execute("CREATE TRIGGER IF NOT EXISTS main.rio_v303_no_"+action.lower()+
                " BEFORE "+action+" ON "+TABLE+" BEGIN SELECT RAISE(ABORT,'append only'); END")
        expected = (expected_snapshot_sha256,expected_seal_sha256,snapshot_raw,seal_raw)
        stored = _archive_row(db,pin)
        if stored is not None:
            if stored!=expected:
                return False,"HISTORICAL_ARCHIVE_CONFLICT"
            db.commit()
            return True,ALREADY
        if _rows(db)!=rows:
            return False,"HISTORICAL_ARCHIVE_CAPTURE_DIVERGENCE"
        count,size = db.execute("SELECT count(*),coalesce(sum(length(snapshot)+length(seal)),0)"
                                " FROM main."+TABLE).fetchone()
        if count>=MAX_ARCHIVES or size+len(snapshot_raw)+len(seal_raw)>MAX_ARCHIVE_BYTES:
            return False,"HISTORICAL_ARCHIVE_CAPACITY"
        db.execute("INSERT INTO main."+TABLE+" VALUES(?,?,?,?,?)",(pin,*expected))
        if _archive_row(db,pin)!=expected:
            raise ValueError("archive readback")
        db.commit()
        return True,RECORDED
    except ERRORS:
        return False,"INVALID_HISTORICAL_ARCHIVE"
    finally:
        if db.in_transaction:
            db.rollback()


def set_pin(entries):
    if (type(entries) is not tuple or len(entries)>MAX_ARCHIVES
            or any(type(e) is not tuple or len(e)!=3 or not all(_pin(p) for p in e)
                   for e in entries)
            or tuple(sorted(entries))!=entries or len({e[0] for e in entries})!=len(entries)):
        raise ValueError("invalid archive set")
    return _hash(SET_DOMAIN+_canonical(entries))


def ledger_subject(*, federation_id, entries, previous_entries, archive_keys):
    if not _pin(federation_id):
        raise ValueError("invalid federation")
    current, previous = set_pin(entries),set_pin(previous_entries)
    if not set(previous_entries)<=set(entries):
        raise ValueError("archive rollback")
    return dict(version=1,scope="RIO-V30.3-ARCHIVE-LEDGER",federation_id=federation_id,
        archive_roster_sha256=roster(archive_keys),count=len(entries),set_sha256=current,
        previous_count=len(previous_entries),previous_set_sha256=previous,
        go13="HOLD",authorization="DENY")


def audit(*, db, federation_id, entries, expected_set_sha256, previous_entries,
          expected_previous_set_sha256, archive_keys, archive_roster_pin,
          checkpoint_raw, expected_checkpoint_sha256):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_HISTORICAL_ARCHIVE_RUNTIME"
    try:
        if type(archive_keys) is not dict:
            raise ValueError("invalid archive roster")
        keys = dict(archive_keys)
        if (roster(keys)!=archive_roster_pin or set_pin(entries)!=expected_set_sha256
                or set_pin(previous_entries)!=expected_previous_set_sha256):
            raise ValueError("archive anchor divergence")
        expected = ledger_subject(federation_id=federation_id,entries=entries,
                                   previous_entries=previous_entries,archive_keys=keys)
        verify_envelope(_envelope(checkpoint_raw,MAX_SEAL),expected_checkpoint_sha256,
                        keys,LEDGER_DOMAIN,expected)
        db.execute("BEGIN")
        if db.execute("SELECT count(*) FROM main."+TABLE).fetchone()[0]!=len(entries):
            return False,"HISTORICAL_ARCHIVE_COUNT_DIVERGENCE"
        if db.execute("SELECT count(*) FROM main."+RECEIPTS).fetchone()[0]!=len(entries):
            return False,"HISTORICAL_RECEIPT_COUNT_DIVERGENCE"
        total = 0
        for incident_pin,snapshot_pin,seal_pin in entries:
            stored = _archive_row(db,incident_pin)
            if stored is None or stored[:2]!=(snapshot_pin,seal_pin):
                raise ValueError("missing archive")
            raw,seal = stored[2:]
            if type(raw) is not bytes or type(seal) is not bytes:
                raise ValueError("invalid archive bytes")
            total += len(raw)+len(seal)
            if total>MAX_ARCHIVE_BYTES:
                raise ValueError("archive byte budget")
            pin,attestation,_ = _replay(raw,snapshot_pin,seal,seal_pin,keys,federation_id)
            if pin!=incident_pin or live_receipt(db,pin)!=attestation:
                raise ValueError("historical receipt divergence")
        return True,PASS
    except ERRORS:
        return False,"INVALID_HISTORICAL_ARCHIVE"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args,**kwargs):
    return False
