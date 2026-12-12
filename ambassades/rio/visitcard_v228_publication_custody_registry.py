"""Local custody receipt index with externally retained anti-rollback anchors.

Stores v22.4 dual publication observer digest commitments, not full signed evidence. Full historical evidence
and independent trust anchors must be retained elsewhere. Never authorizes
execution. One observation pair per successive generation, starting at zero.
"""
import sqlite3
from visitcard_v126_consumption_highwater import _hex
from visitcard_v74_trusted_time import _digest
from visitcard_v224_publication_custody import verify_in_transaction as verify_custody

TABLE="rio_v228_publication_custody"
GENESIS="0"*64
MAX_RECORDS=257
FIELDS=("generation","identity","marker_sha256","succession_sha256","publication_sha256",
        "checkpoint_sha256","observer_a_sha256","observer_b_sha256","previous_sha256","entry_sha256")
ERRORS=(sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
        OverflowError,RecursionError,RuntimeError)

def read_history(db,identity):
    if type(db) is not sqlite3.Connection or not db.in_transaction or not _hex(identity):
        raise ValueError("invalid custody runtime")
    if db.execute("SELECT singleton,identity FROM main.rio_v124_identity LIMIT 2").fetchall()!=[(1,identity)]:
        raise ValueError("registry identity mismatch")
    if db.execute("SELECT type FROM main.sqlite_schema WHERE name=?",(TABLE,)).fetchall()!=[("table",)]:
        raise ValueError("custody registry missing")
    rows=db.execute("SELECT "+",".join(FIELDS)+" FROM main.rio_v228_publication_custody ORDER BY generation LIMIT ?",(MAX_RECORDS+1,)).fetchall()
    if len(rows)>MAX_RECORDS:
        raise ValueError("custody capacity exceeded")
    history=[]
    previous=GENESIS
    marker=None
    for generation,row in enumerate(rows):
        item=dict(zip(FIELDS,row))
        if (type(item["generation"]) is not int or item["generation"]!=generation
            or item["identity"]!=identity or not all(_hex(item[k]) for k in FIELDS[1:])
            or item["previous_sha256"]!=previous
            or (marker is not None and item["marker_sha256"]!=marker)
            or item["entry_sha256"]!=_digest({k:item[k] for k in FIELDS[:-1]})):
            raise ValueError("custody lineage invalid")
        marker=item["marker_sha256"]
        previous=item["entry_sha256"]
        history.append(item)
    return history

def initialize(db,*,identity):
    """Explicit local setup; does not establish trusted genesis."""
    if type(db) is not sqlite3.Connection or db.in_transaction or not _hex(identity):
        raise ValueError("invalid initialization runtime")
    db.execute("BEGIN IMMEDIATE")
    try:
        db.execute("""CREATE TABLE IF NOT EXISTS main.rio_v228_publication_custody(
            generation INTEGER PRIMARY KEY,identity TEXT NOT NULL,marker_sha256 TEXT NOT NULL,
            succession_sha256 TEXT NOT NULL,publication_sha256 TEXT NOT NULL,
            checkpoint_sha256 TEXT NOT NULL,observer_a_sha256 TEXT NOT NULL,
            observer_b_sha256 TEXT NOT NULL,previous_sha256 TEXT NOT NULL,
            entry_sha256 TEXT NOT NULL UNIQUE)""")
        db.execute("""CREATE TRIGGER IF NOT EXISTS main.rio_v228_no_update
            BEFORE UPDATE ON rio_v228_publication_custody
            BEGIN SELECT RAISE(ABORT,'immutable custody index'); END""")
        db.execute("""CREATE TRIGGER IF NOT EXISTS main.rio_v228_no_delete
            BEFORE DELETE ON rio_v228_publication_custody
            BEGIN SELECT RAISE(ABORT,'immutable custody index'); END""")
        read_history(db,identity)
        db.commit()
    finally:
        if db.in_transaction:
            db.rollback()

def entry_subject(*,identity,marker_pin,publication_config,expected_a_sha256,
        expected_b_sha256,previous_entry_sha256):
    cp=publication_config["checkpoint_config"]
    lineage=cp["succession_config"]
    item=dict(generation=len(lineage["history"]),identity=identity,
        marker_sha256=marker_pin,succession_sha256=lineage["expected_history_sha256"],
        publication_sha256=publication_config["expected_receipts_sha256"],
        checkpoint_sha256=cp["expected_checkpoint_sha256"],
        observer_a_sha256=expected_a_sha256,observer_b_sha256=expected_b_sha256,
        previous_sha256=previous_entry_sha256)
    if not 0<=item["generation"]<MAX_RECORDS or not all(_hex(item[k]) for k in FIELDS[1:-1]):
        raise ValueError("invalid custody entry")
    item["entry_sha256"]=_digest(item)
    return item

def anchored(history,history_pin,end_pin):
    return (_hex(history_pin) and _hex(end_pin) and _digest(history)==history_pin
            and (history[-1]["entry_sha256"] if history else GENESIS)==end_pin)

def record(*,db,identity,marker_pin,expected_history_sha256,expected_end_sha256,
        expected_next_history_sha256,expected_next_end_sha256,**custody_config):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"PUBLICATION_CUSTODY_REGISTRY_RUNTIME_INVALID"
        db.execute("BEGIN IMMEDIATE")
        try:
            history=read_history(db,identity)
            if not anchored(history,expected_history_sha256,expected_end_sha256):
                return False,"PUBLICATION_CUSTODY_REGISTRY_PREDECESSOR_DIVERGENCE"
            result=verify_custody(db=db,identity=identity,marker_pin=marker_pin,**custody_config)
            if result!=(True,"VERIFIED_DUAL_PUBLICATION_CUSTODY_INFORMATIONAL_HOLD"):
                return result
            publication=custody_config["publication_config"]
            lineage=publication["checkpoint_config"]["succession_config"]
            generation=len(lineage["history"])
            if generation>=MAX_RECORDS:
                return False,"PUBLICATION_CUSTODY_REGISTRY_CAPACITY_EXHAUSTED"
            if generation<len(history):
                old=history[generation]
                item=entry_subject(identity=identity,marker_pin=marker_pin,publication_config=publication,
                    expected_a_sha256=custody_config["expected_a_sha256"],
                    expected_b_sha256=custody_config["expected_b_sha256"],
                    previous_entry_sha256=old["previous_sha256"])
                if generation!=len(history)-1 or old!=item:
                    return False,"PUBLICATION_CUSTODY_REGISTRY_HISTORICAL_CONFLICT"
                if not anchored(history,expected_next_history_sha256,expected_next_end_sha256):
                    return False,"PUBLICATION_CUSTODY_REGISTRY_SUCCESSOR_DIVERGENCE"
                return True,"PUBLICATION_CUSTODY_RECEIPTS_ALREADY_RECORDED_HOLD"
            if generation!=len(history):
                return False,"PUBLICATION_CUSTODY_REGISTRY_GENERATION_GAP"
            if history:
                old=history[-1]
                if (old["marker_sha256"]!=marker_pin
                    or old["succession_sha256"]!=_digest(lineage["history"][:-1])
                    or old["publication_sha256"]!=_digest(publication["receipts"][:-1])
                    or old["checkpoint_sha256"]!=_digest(publication["checkpoint_config"]["checkpoints"][-2])):
                    return False,"PUBLICATION_CUSTODY_REGISTRY_PREFIX_DIVERGENCE"
            item=entry_subject(identity=identity,marker_pin=marker_pin,publication_config=publication,
                expected_a_sha256=custody_config["expected_a_sha256"],
                expected_b_sha256=custody_config["expected_b_sha256"],
                previous_entry_sha256=expected_end_sha256)
            expected=history+[item]
            if not anchored(expected,expected_next_history_sha256,expected_next_end_sha256):
                return False,"PUBLICATION_CUSTODY_REGISTRY_SUCCESSOR_DIVERGENCE"
            db.execute("INSERT INTO main.rio_v228_publication_custody VALUES (?,?,?,?,?,?,?,?,?,?)",
                tuple(item[k] for k in FIELDS))
            if read_history(db,identity)!=expected:
                return False,"PUBLICATION_CUSTODY_REGISTRY_READBACK_DIVERGENCE"
            db.commit()
            return True,"PUBLICATION_CUSTODY_RECEIPTS_RECORDED_HOLD"
        finally:
            if db.in_transaction:
                db.rollback()
    except ERRORS:
        return False,"INVALID_PUBLICATION_CUSTODY_REGISTRY"

def inspect(*,db,identity,expected_history_sha256,expected_end_sha256):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"PUBLICATION_CUSTODY_REGISTRY_RUNTIME_INVALID"
        db.execute("BEGIN")
        try:
            if not anchored(read_history(db,identity),expected_history_sha256,expected_end_sha256):
                return False,"PUBLICATION_CUSTODY_REGISTRY_HISTORY_DIVERGENCE"
            return True,"VERIFIED_PUBLICATION_CUSTODY_RECEIPT_INDEX_HOLD"
        finally:
            if db.in_transaction:
                db.rollback()
    except ERRORS:
        return False,"INVALID_PUBLICATION_CUSTODY_REGISTRY"

def execution_permitted(*args,**kwargs):
    return False
