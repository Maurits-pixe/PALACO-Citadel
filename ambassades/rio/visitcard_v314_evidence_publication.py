"""RIO v31.4 durable external evidence commitments, HOLD only.

Persist signed metadata and independent publication claims, not opaque
evidence bodies or secrets. Historical bodies remain external.
"""
import sqlite3

from cryptography.exceptions import InvalidTag
from visitcard_v313_blocker_evidence import (
    verify_in_transaction as verify_evidence, PASS as EVIDENCE_PASS, _source,
    evidence_subject, checkpoint_subject, set_pin, DOMAIN as EVIDENCE_DOMAIN,
    CHECKPOINT_DOMAIN, MAX_ENVELOPE, BLOCKERS,
)
from visitcard_v312_governance_ledger import TABLE as AUDITS, subject as audit_subject, DOMAIN as AUDIT_DOMAIN
from visitcard_v311_governance_audit import _separate_historical
from visitcard_v285_consistent_custody_source_replay import _capture_consistent, _thaw
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v288_producer_journal import _hash
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

TABLE="rio_v314_evidence_publications"
DOMAIN=b"PALACO-RIO-V314-PUBLICATION-RECEIPT\x00"
ENTRY=b"PALACO-RIO-V314-PUBLICATION-ENTRY\x00"
ZERO="0"*64
MAX_RECORDS=64
MAX_BUNDLE=98304
PASS="VERIFIED_EXTERNAL_EVIDENCE_PUBLICATION_HISTORY_HOLD"
RECORDED="EXTERNAL_EVIDENCE_PUBLICATION_RECORDED_HOLD"
ALREADY="EXTERNAL_EVIDENCE_PUBLICATION_ALREADY_RECORDED_HOLD"


def receipt_subject(*,federation_id,sequence,previous_head,bundle_pin,
                    source_audit_pin,source_head,evidence_set_pin,publisher_keys):
    if (type(sequence) is not int or not 1<=sequence<=MAX_RECORDS
            or not all(_pin(p) for p in (federation_id,previous_head,bundle_pin,
                         source_audit_pin,source_head,evidence_set_pin))
            or (sequence==1)!=(previous_head==ZERO)):
        raise ValueError("invalid publication receipt")
    return dict(version=1,scope="RIO-V31.4-PUBLICATION-RECEIPT",
        federation_id=federation_id,sequence=sequence,previous_sha256=previous_head,
        bundle_sha256=bundle_pin,audit_sha256=source_audit_pin,
        audit_head_sha256=source_head,evidence_set_sha256=evidence_set_pin,
        publisher_roster_sha256=roster(publisher_keys),
        disposition="PUBLICATION_CLAIM_ONLY",go13="HOLD",authorization="DENY")


def entry_pin(sequence,previous_head,bundle_pin,receipt_pin):
    if (type(sequence) is not int or not 1<=sequence<=MAX_RECORDS
            or not all(_pin(p) for p in (previous_head,bundle_pin,receipt_pin))):
        raise ValueError("invalid publication entry")
    return _hash(ENTRY+_canonical([sequence,previous_head,bundle_pin,receipt_pin]))


def bundle(config):
    """Build public commitment envelope; admission still requires full replay."""
    src=config["source"]
    items=config["evidence"]
    if type(items) is not dict or len(items)>len(BLOCKERS):
        raise ValueError("invalid evidence items")
    claims=[]
    for blocker,item in sorted(items.items()):
        raw,pin,attestation,attestation_pin=item
        if type(raw) is not bytes or _hash(raw)!=pin or _hash(attestation)!=attestation_pin:
            raise ValueError("evidence pin divergence")
        claims.append(dict(blocker=blocker,sha256=pin,size=len(raw),
                           attestation=_envelope(attestation,MAX_ENVELOPE)))
    obj=dict(version=1,audit_checkpoint=_envelope(src["checkpoint_raw"],MAX_ENVELOPE),
        evidence_checkpoint=_envelope(config["checkpoint_raw"],MAX_ENVELOPE),claims=claims)
    raw=_canonical(obj)
    if len(raw)>MAX_BUNDLE:
        raise ValueError("bundle capacity")
    return raw


def _audit_row(db,count):
    rows=db.execute("SELECT entry_pin,report_pin FROM main."+AUDITS+" WHERE seq=? LIMIT 2",
                    (count,)).fetchall()
    if len(rows)!=1 or not all(_pin(p) for p in rows[0]):
        raise ValueError("source audit row")
    return rows[0]


def _bundle_verified(db,raw,config):
    obj=_envelope(raw,MAX_BUNDLE)
    if (set(obj)!={"version","audit_checkpoint","evidence_checkpoint","claims"}
            or type(obj["version"]) is not int or obj["version"]!=1
            or type(obj["claims"]) is not list or len(obj["claims"])>len(BLOCKERS)):
        raise ValueError("publication bundle shape")
    src=config["source"]
    federation=src["config"]["ledger"]["federation_id"]
    audit=obj["audit_checkpoint"]
    p=audit["payload"]
    count,minimum=p["count"],p["minimum_count"]
    if (type(count) is not int or type(minimum) is not int
            or not 1<=minimum<=count<=src["expected_count"]):
        raise ValueError("publication source count")
    head,audit_pin=_audit_row(db,count)
    prefix,_=_audit_row(db,minimum)
    audit_checkpoint_pin=_hash(_canonical(audit))
    expected=audit_subject(federation_id=federation,count=count,head=head,
        minimum_count=minimum,trusted_prefix_head=prefix,
        reviewer_roster_pin=src["reviewer_roster_pin"],witness_keys=src["witness_keys"],
        latest_audit_pin=audit_pin)
    verify_envelope(audit,audit_checkpoint_pin,src["witness_keys"],AUDIT_DOMAIN,expected)
    common=dict(federation_id=federation,audit_pin=audit_pin,ledger_head=head,
                ledger_checkpoint_pin=audit_checkpoint_pin)
    ak,ck=config["attestor_keys"],config["checkpoint_keys"]
    entries=[]
    for claim in obj["claims"]:
        if type(claim) is not dict or set(claim)!={"blocker","sha256","size","attestation"}:
            raise ValueError("publication claim shape")
        env=claim["attestation"]
        pin=_hash(_canonical(env))
        expected=evidence_subject(**common,blocker=claim["blocker"],evidence_pin=claim["sha256"],
                                  evidence_size=claim["size"],attestor_keys=ak)
        verify_envelope(env,pin,ak,EVIDENCE_DOMAIN,expected)
        entries.append((claim["blocker"],claim["sha256"],pin))
    entries=tuple(entries)
    digest=set_pin(entries)
    cp=obj["evidence_checkpoint"]
    expected=checkpoint_subject(**common,entries=entries,attestor_keys=ak,checkpoint_keys=ck)
    verify_envelope(cp,_hash(_canonical(cp)),ck,CHECKPOINT_DOMAIN,expected)
    return count,common,digest


def _current(db,config,publisher_keys,publisher_roster_pin):
    if type(config) is not dict or "db" in config or type(publisher_keys) is not dict:
        raise ValueError("invalid publication config")
    private=_thaw(_capture_consistent(dict(config=config,publisher_keys=publisher_keys)))
    c,pk=private["config"],private["publisher_keys"]
    result=verify_evidence(db=db,**c)
    if type(result) is not tuple or result!=(True,EVIDENCE_PASS) or result[0] is not True:
        raise ValueError("current evidence refused")
    if roster(pk)!=publisher_roster_pin:
        raise ValueError("publisher roster pin")
    source,_,bindings,roles=_source(db,c["source"])
    for group in (roles,c["attestor_keys"],c["checkpoint_keys"]):
        if set(pk)&set(group) or set(pk.values())&set(group.values()):
            raise ValueError("publisher witness reuse")
    _separate_historical(db,source["ledger"],bindings,pk)
    raw=bundle(c)
    _bundle_verified(db,raw,c)
    return c,pk,raw


def _history(db,c,pk):
    objects=db.execute("SELECT type FROM main.sqlite_master WHERE name=?",(TABLE,)).fetchall()
    if not objects:
        return []
    if objects!=[("table",)]:
        raise ValueError("invalid publication storage")
    rows=db.execute("SELECT seq,previous,entry_pin,bundle_pin,receipt_pin,"
        "CASE WHEN length(bundle)<=? THEN bundle ELSE NULL END,"
        "CASE WHEN length(receipt)<=? THEN receipt ELSE NULL END FROM main."+TABLE+
        " ORDER BY seq LIMIT ?",(MAX_BUNDLE,MAX_ENVELOPE,MAX_RECORDS+1)).fetchall()
    if len(rows)>MAX_RECORDS:
        raise ValueError("publication capacity")
    head=ZERO
    last_count=0
    history=[]
    for i,(seq,previous,end,bpin,rpin,raw,receipt) in enumerate(rows,1):
        if (type(seq) is not int or seq!=i or previous!=head
                or type(raw) is not bytes or type(receipt) is not bytes
                or _hash(raw)!=bpin or _hash(receipt)!=rpin
                or entry_pin(i,head,bpin,rpin)!=end):
            raise ValueError("publication chain divergence")
        count,common,digest=_bundle_verified(db,raw,c)
        if count<=last_count:
            raise ValueError("publication source rollback or conflict")
        expected=receipt_subject(federation_id=common["federation_id"],sequence=i,
            previous_head=head,bundle_pin=bpin,source_audit_pin=common["audit_pin"],
            source_head=common["ledger_head"],evidence_set_pin=digest,publisher_keys=pk)
        verify_envelope(_envelope(receipt,MAX_ENVELOPE),rpin,pk,DOMAIN,expected)
        history.append((end,bpin,rpin,raw,receipt,count))
        head,last_count=end,count
    return history


def record(*,db,config,publisher_keys,publisher_roster_pin,receipt_raw,
           expected_receipt_sha256,expected_count,expected_head):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_PUBLICATION_LEDGER_RUNTIME",None
    try:
        if (type(expected_count) is not int or not 0<=expected_count<=MAX_RECORDS
                or not _pin(expected_head) or not _pin(expected_receipt_sha256)):
            raise ValueError("publication anchors")
        db.execute("BEGIN IMMEDIATE")
        c,pk,raw=_current(db,config,publisher_keys,publisher_roster_pin)
        history=_history(db,c,pk)
        head=history[-1][0] if history else ZERO
        if len(history)!=expected_count or head!=expected_head:
            return False,"PUBLICATION_LEDGER_HEAD_DIVERGENCE",None
        bpin=_hash(raw)
        if history and history[-1][1:5]==(bpin,expected_receipt_sha256,raw,receipt_raw):
            db.commit()
            return True,ALREADY,head
        count,common,digest=_bundle_verified(db,raw,c)
        if len(history)>=MAX_RECORDS or (history and count<=history[-1][-1]):
            return False,"PUBLICATION_LEDGER_CAPACITY_OR_CONFLICT",None
        seq=len(history)+1
        expected=receipt_subject(federation_id=common["federation_id"],sequence=seq,
            previous_head=head,bundle_pin=bpin,source_audit_pin=common["audit_pin"],
            source_head=common["ledger_head"],evidence_set_pin=digest,publisher_keys=pk)
        verify_envelope(_envelope(receipt_raw,MAX_ENVELOPE),expected_receipt_sha256,pk,DOMAIN,expected)
        end=entry_pin(seq,head,bpin,expected_receipt_sha256)
        db.execute("CREATE TABLE IF NOT EXISTS main."+TABLE+
            " (seq INTEGER PRIMARY KEY,previous TEXT NOT NULL,entry_pin TEXT UNIQUE NOT NULL,"
            "bundle_pin TEXT UNIQUE NOT NULL,receipt_pin TEXT UNIQUE NOT NULL,"
            "bundle BLOB NOT NULL,receipt BLOB NOT NULL)")
        for action in ("UPDATE","DELETE"):
            db.execute("CREATE TRIGGER IF NOT EXISTS main.rio_v314_no_"+action.lower()+
                " BEFORE "+action+" ON "+TABLE+" BEGIN SELECT RAISE(ABORT,'append only'); END")
        db.execute("INSERT INTO main."+TABLE+" VALUES(?,?,?,?,?,?,?)",
                   (seq,head,end,bpin,expected_receipt_sha256,raw,receipt_raw))
        if _history(db,c,pk)!=history+[(end,bpin,expected_receipt_sha256,raw,receipt_raw,count)]:
            raise ValueError("publication readback")
        db.commit()
        return True,RECORDED,end
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_PUBLICATION_LEDGER",None
    finally:
        if db.in_transaction:
            db.rollback()


def inspect(*,db,config,publisher_keys,publisher_roster_pin,expected_count,
            expected_head,minimum_count,trusted_prefix_head,expected_latest_receipt_sha256):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_PUBLICATION_LEDGER_RUNTIME"
    try:
        if (type(expected_count) is not int or type(minimum_count) is not int
                or not 1<=minimum_count<=expected_count<=MAX_RECORDS
                or not all(_pin(p) for p in (expected_head,trusted_prefix_head,
                                            expected_latest_receipt_sha256))):
            raise ValueError("invalid publication pins")
        db.execute("BEGIN")
        c,pk,raw=_current(db,config,publisher_keys,publisher_roster_pin)
        history=_history(db,c,pk)
        if (len(history)!=expected_count or history[-1][0]!=expected_head
                or history[minimum_count-1][0]!=trusted_prefix_head
                or history[-1][2]!=expected_latest_receipt_sha256 or history[-1][3]!=raw):
            return False,"PUBLICATION_LEDGER_ANCHOR_DIVERGENCE"
        return True,PASS
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_PUBLICATION_LEDGER"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args,**kwargs):
    return False
