"""RIO v31.2 durable governance audit ledger, informational HOLD only.

Persist signed reports and public rotation manifests, never decryption keys.
Historical reports are signature-checked and compared with current verified
prefixes; this is not full historical replay of each old audit configuration.
"""
import sqlite3

from cryptography.exceptions import InvalidTag
from visitcard_v311_governance_audit import (
    _assess, _roles, _separate_historical, DOMAIN as AUDIT_DOMAIN, BLOCKERS,
)
from visitcard_v310_authority_succession import set_pin, succession_pin, authority_pin
from visitcard_v305_encrypted_archive_ledger import replay, set_pin as archive_pin
from visitcard_v306_key_rotation import REPLAY_FIELDS
from visitcard_v285_consistent_custody_source_replay import _capture_consistent, _thaw
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v288_producer_journal import _hash
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

TABLE="rio_v312_governance_audits"
DOMAIN=b"PALACO-RIO-V312-GOVERNANCE-LEDGER-CHECKPOINT\x00"
ENTRY=b"PALACO-RIO-V312-GOVERNANCE-LEDGER-ENTRY\x00"
ZERO="0"*64
MAX_REPORTS=64
MAX_REPORT=8192
MAX_MANIFEST=32768
PASS="VERIFIED_GOVERNANCE_AUDIT_LEDGER_INFORMATIONAL_HOLD"
RECORDED="GOVERNANCE_AUDIT_RECORDED_HOLD"
ALREADY="GOVERNANCE_AUDIT_ALREADY_RECORDED_HOLD"


def entry_pin(sequence,previous,audit_pin,manifest_pin):
    if (type(sequence) is not int or not 1<=sequence<=MAX_REPORTS
            or not all(_pin(p) for p in (previous,audit_pin,manifest_pin))
            or (sequence==1)!=(previous==ZERO)):
        raise ValueError("invalid audit entry")
    return _hash(ENTRY+_canonical([sequence,previous,audit_pin,manifest_pin]))


def subject(*,federation_id,count,head,minimum_count,trusted_prefix_head,
            reviewer_roster_pin,witness_keys,latest_audit_pin):
    if (not all(_pin(p) for p in (federation_id,head,trusted_prefix_head,
                                  reviewer_roster_pin,latest_audit_pin))
            or type(count) is not int or type(minimum_count) is not int
            or not 1<=minimum_count<=count<=MAX_REPORTS
            or (count==minimum_count and head!=trusted_prefix_head)):
        raise ValueError("invalid audit checkpoint")
    return dict(version=1,scope="RIO-V31.2-GOVERNANCE-LEDGER-CHECKPOINT",
        federation_id=federation_id,count=count,head_sha256=head,
        minimum_count=minimum_count,trusted_prefix_sha256=trusted_prefix_head,
        reviewer_roster_sha256=reviewer_roster_pin,witness_roster_sha256=roster(witness_keys),
        latest_audit_sha256=latest_audit_pin,production_ready=False,go13="HOLD",authorization="DENY")


def _manifest(entries,previous):
    set_pin(entries)
    set_pin(previous)
    if not set(previous)<=set(entries):
        raise ValueError("invalid prior rotation set")
    raw=_canonical(dict(entries=entries,previous=previous))
    if len(raw)>MAX_MANIFEST:
        raise ValueError("manifest capacity")
    return raw


def _read_manifest(raw):
    obj=_envelope(raw,MAX_MANIFEST)
    if set(obj)!={"entries","previous"}:
        raise ValueError("manifest shape")
    if any(type(obj[k]) is not list or any(type(e) is not list for e in obj[k])
           for k in obj):
        raise ValueError("manifest type")
    entries,previous=(tuple(tuple(e) for e in obj[k]) for k in ("entries","previous"))
    if _manifest(entries,previous)!=raw:
        raise ValueError("manifest canonicality")
    return entries,previous


def _prefix_report(p,current,c,entries,previous):
    if type(p) is not dict or set(p)!=set(current):
        raise ValueError("report schema")
    fixed=("version","scope","federation_id","reviewer_roster_sha256",
           "governance_roster_sha256","witness_roster_sha256","authority_genesis_roster_sha256",
           "recovery_genesis_roster_sha256","custody_roster_sha256","archive_roster_sha256",
           "historical_role_separation","cryptographic_status","production_ready","go13","authorization")
    if any(type(p[k]) is not type(current[k]) or p[k]!=current[k] for k in fixed):
        raise ValueError("historical scope divergence")
    for k in current:
        if k.endswith("_sha256") and k!="active_key_sha256" and not _pin(p[k]):
            raise ValueError("invalid report pin")
    ledger=c["ledger"]
    n,m=p["lifecycle_count"],p["lifecycle_minimum_count"]
    if (type(n) is not int or type(m) is not int or not 1<=m<=n<=current["lifecycle_count"]
            or p["lifecycle_head_sha256"]!=_hash(ledger["events"][n-1])
            or p["lifecycle_prefix_sha256"]!=_hash(ledger["events"][m-1])):
        raise ValueError("historical lifecycle divergence")
    old=dict(ledger,events=ledger["events"][:n],expected_count=n,
             expected_head=p["lifecycle_head_sha256"],minimum_count=m,
             trusted_prefix_head=p["lifecycle_prefix_sha256"])
    bindings,active=replay(**{k:old[k] for k in REPLAY_FIELDS})
    if (type(p["archive_count"]) is not int or p["archive_count"]!=len(bindings)
            or p["archive_set_sha256"]!=archive_pin(bindings)
            or p["active_key_sha256"]!=active):
        raise ValueError("historical archive divergence")
    for prefix,field,digest,initial in (
        ("recovery","rotations",succession_pin,c["recovery_roster_pin"]),
        ("authority","authority_history",authority_pin,c["authority_roster_pin"])):
        count,minimum=p[prefix+"_count"],p[prefix+"_minimum_count"]
        if (type(count) is not int or type(minimum) is not int
                or not 0<=minimum<=count<=current[prefix+"_count"]
                or p[prefix+"_sha256"]!=digest(c[field][:count])
                or p[prefix+"_prefix_sha256"]!=digest(c[field][:minimum])):
            raise ValueError("historical succession divergence")
        terminal=initial
        for raw in c[field][:count]:
            payload=_envelope(raw,16384)["incoming"]["payload"]
            if payload["effective_count"]>n:
                raise ValueError("historical succession boundary")
            terminal=payload["incoming_roster_sha256"]
        if p["current_"+prefix+"_roster_sha256"]!=terminal:
            raise ValueError("historical terminal roster divergence")
    if (type(p["rotation_count"]) is not int or type(p["previous_rotation_count"]) is not int
            or p["rotation_count"]!=len(entries) or p["previous_rotation_count"]!=len(previous)
            or p["rotation_set_sha256"]!=set_pin(entries)
            or p["previous_rotation_set_sha256"]!=set_pin(previous)
            or not set(entries)<=set(c["entries"])):
        raise ValueError("historical rotation set divergence")
    for entry in entries:
        if _envelope(c["historical_checkpoints"][entry[3]],8192)["payload"]["count"]>n:
            raise ValueError("historical rotation boundary")
    blockers=list(BLOCKERS)+([] if bindings else ["NO_HISTORICAL_ARCHIVE_EVIDENCE"])
    if p["blockers"]!=blockers:
        raise ValueError("historical blocker divergence")


def _history(db,current,c,keys):
    obj=db.execute("SELECT type FROM main.sqlite_master WHERE name=?",(TABLE,)).fetchall()
    if not obj:
        return []
    if obj!=[("table",)]:
        raise ValueError("invalid audit storage")
    rows=db.execute("SELECT seq,previous,report_pin,entry_pin,"
        "CASE WHEN length(report)<=8192 THEN report ELSE NULL END,"
        "CASE WHEN length(manifest)<=32768 THEN manifest ELSE NULL END"
        " FROM main."+TABLE+" ORDER BY seq LIMIT ?",(MAX_REPORTS+1,)).fetchall()
    if len(rows)>MAX_REPORTS:
        raise ValueError("audit capacity")
    history=[]
    head=ZERO
    seen=set()
    last=None
    for i,(seq,previous,pin,end,raw,manifest) in enumerate(rows,1):
        if (type(seq) is not int or seq!=i or previous!=head
                or type(raw) is not bytes or type(manifest) is not bytes
                or _hash(raw)!=pin or pin in seen
                or entry_pin(i,head,pin,_hash(manifest))!=end):
            raise ValueError("audit chain divergence")
        env=_envelope(raw,MAX_REPORT)
        p=env["payload"]
        verify_envelope(env,pin,keys,AUDIT_DOMAIN,p)
        entries,prior=_read_manifest(manifest)
        _prefix_report(p,current,c,entries,prior)
        if last is not None:
            old,old_entries,old_prior=last
            if (any(p[k]<old[k] for k in ("lifecycle_count","lifecycle_minimum_count",
                    "recovery_count","recovery_minimum_count","authority_count","authority_minimum_count"))
                    or not set(old_entries)<=set(entries)
                    or not set(old_prior)<=set(prior)):
                raise ValueError("audit rollback")
        last=(p,entries,prior)
        seen.add(pin)
        head=end
        history.append((end,pin,raw,manifest))
    return history


def _inputs(db,config,reviewer_keys,reviewer_roster_pin,audit_raw,expected_audit_sha256):
    captured=_thaw(_capture_consistent(dict(config=config,reviewer_keys=reviewer_keys)))
    c,keys=captured["config"],captured["reviewer_keys"]
    p=_assess(db,c,keys,reviewer_roster_pin)
    verify_envelope(_envelope(audit_raw,MAX_REPORT),expected_audit_sha256,keys,AUDIT_DOMAIN,p)
    manifest=_manifest(c["entries"],c["previous_entries"])
    return c,keys,p,manifest


def record(*,db,config,reviewer_keys,reviewer_roster_pin,audit_raw,expected_audit_sha256,
           expected_count,expected_head):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_GOVERNANCE_LEDGER_RUNTIME",None
    try:
        if (type(expected_count) is not int or not 0<=expected_count<=MAX_REPORTS
                or not _pin(expected_head)):
            raise ValueError("invalid previous anchor")
        db.execute("BEGIN IMMEDIATE")
        c,keys,p,manifest=_inputs(db,config,reviewer_keys,reviewer_roster_pin,
                                  audit_raw,expected_audit_sha256)
        history=_history(db,p,c,keys)
        head=history[-1][0] if history else ZERO
        if len(history)!=expected_count or head!=expected_head:
            return False,"GOVERNANCE_LEDGER_HEAD_DIVERGENCE",None
        if history and history[-1][1]==expected_audit_sha256:
            if history[-1][2:]!=(audit_raw,manifest):
                raise ValueError("audit retry divergence")
            db.commit()
            return True,ALREADY,head
        if len(history)>=MAX_REPORTS or any(r[1]==expected_audit_sha256 for r in history):
            return False,"GOVERNANCE_LEDGER_CAPACITY_OR_REPLAY",None
        db.execute("CREATE TABLE IF NOT EXISTS main."+TABLE+
            " (seq INTEGER PRIMARY KEY,previous TEXT NOT NULL,report_pin TEXT UNIQUE NOT NULL,"
            "entry_pin TEXT UNIQUE NOT NULL,report BLOB NOT NULL,manifest BLOB NOT NULL)")
        for action in ("UPDATE","DELETE"):
            db.execute("CREATE TRIGGER IF NOT EXISTS main.rio_v312_no_"+action.lower()+
                " BEFORE "+action+" ON "+TABLE+" BEGIN SELECT RAISE(ABORT,'append only'); END")
        end=entry_pin(len(history)+1,head,expected_audit_sha256,_hash(manifest))
        db.execute("INSERT INTO main."+TABLE+" VALUES(?,?,?,?,?,?)",
                   (len(history)+1,head,expected_audit_sha256,end,audit_raw,manifest))
        if _history(db,p,c,keys)!=history+[(end,expected_audit_sha256,audit_raw,manifest)]:
            raise ValueError("audit readback divergence")
        db.commit()
        return True,RECORDED,end
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_GOVERNANCE_AUDIT_LEDGER",None
    finally:
        if db.in_transaction:
            db.rollback()


def inspect(*,db,config,reviewer_keys,reviewer_roster_pin,audit_raw,expected_audit_sha256,
            expected_count,expected_head,minimum_count,trusted_prefix_head,
            witness_keys,witness_roster_pin,checkpoint_raw,expected_checkpoint_sha256):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_GOVERNANCE_LEDGER_RUNTIME"
    try:
        db.execute("BEGIN")
        c,keys,p,manifest=_inputs(db,config,reviewer_keys,reviewer_roster_pin,
                                  audit_raw,expected_audit_sha256)
        if type(witness_keys) is not dict:
            raise ValueError("invalid witness roster")
        wk=dict(witness_keys)
        roles=_roles(c,keys)
        if (roster(wk)!=witness_roster_pin or set(wk)&set(roles)
                or set(wk.values())&set(roles.values())):
            raise ValueError("ledger witness reuse")
        bindings,_=replay(**{k:c["ledger"][k] for k in REPLAY_FIELDS})
        _separate_historical(db,c["ledger"],bindings,wk)
        expected=subject(federation_id=p["federation_id"],count=expected_count,
            head=expected_head,minimum_count=minimum_count,trusted_prefix_head=trusted_prefix_head,
            reviewer_roster_pin=reviewer_roster_pin,witness_keys=wk,
            latest_audit_pin=expected_audit_sha256)
        verify_envelope(_envelope(checkpoint_raw,MAX_REPORT),expected_checkpoint_sha256,wk,DOMAIN,expected)
        history=_history(db,p,c,keys)
        if (len(history)!=expected_count or history[-1]!=(expected_head,expected_audit_sha256,audit_raw,manifest)
                or history[minimum_count-1][0]!=trusted_prefix_head):
            return False,"GOVERNANCE_LEDGER_ANCHOR_DIVERGENCE"
        return True,PASS
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_GOVERNANCE_AUDIT_LEDGER"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args,**kwargs):
    return False
