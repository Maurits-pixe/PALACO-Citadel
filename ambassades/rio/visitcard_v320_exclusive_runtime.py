"""RIO v32.0 signed runtime activation and per-event writer permits.

Persistent insert triggers refuse ordinary legacy connections. This is
not an administrator boundary: privileged code can replace UDFs/schema.
"""
import sqlite3

from cryptography.exceptions import InvalidTag
import visitcard_v319_runtime_enforcement as prior
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v288_producer_journal import _hash
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

ATTEST="rio_v320_activation"
PERMITS="rio_v320_write_permits"
FUNCTION="rio_v320_exact_write"
DOMAIN=b"PALACO-RIO-V320-RUNTIME-ACTIVATION\x00"
WRITE=b"PALACO-RIO-V320-WRITE-PERMIT\x00"
SCHEMA=b"PALACO-RIO-V320-SCHEMA\x00"
PASS="VERIFIED_ATTESTED_RUNTIME_INFORMATIONAL_HOLD"
ACTIVATED="RUNTIME_ACTIVATED_HOLD"
MAX_PERMIT=8192


def _stage(db):
    db.execute("CREATE TABLE main."+ATTEST+
        " (id INTEGER PRIMARY KEY CHECK(id=1),pin TEXT NOT NULL,raw BLOB NOT NULL)")
    db.execute("CREATE TABLE main."+PERMITS+
        " (seq INTEGER PRIMARY KEY,pin TEXT UNIQUE NOT NULL,raw BLOB NOT NULL)")
    for table in (ATTEST,PERMITS):
        for action in ("UPDATE","DELETE"):
            db.execute("CREATE TRIGGER "+table+"_no_"+action.lower()+" BEFORE "+action+
                " ON "+table+" BEGIN SELECT RAISE(ABORT,'immutable runtime evidence'); END")
    db.execute("CREATE TRIGGER "+ATTEST+"_no_replace BEFORE INSERT ON "+ATTEST+
        " WHEN EXISTS(SELECT 1 FROM "+ATTEST+") BEGIN SELECT RAISE(ABORT,'already activated'); END")
    db.execute("CREATE TRIGGER "+PERMITS+"_gate BEFORE INSERT ON "+PERMITS+
        " WHEN "+FUNCTION+"('permit',NEW.seq,NEW.pin,NEW.raw)!=1"+
        " BEGIN SELECT RAISE(ABORT,'write permit required'); END")
    db.execute("CREATE TRIGGER "+prior.TABLE+"_v320_gate BEFORE INSERT ON "+prior.TABLE+
        " WHEN "+FUNCTION+"('event',NEW.seq,NEW.entry_pin,NEW.raw)!=1"+
        " BEGIN SELECT RAISE(ABORT,'runtime writer required'); END")


def schema_pin(db):
    tables=(prior.LEGACY,prior.TABLE,prior.MIGRATION,ATTEST,PERMITS)
    rows=db.execute("SELECT type,name,tbl_name,sql FROM main.sqlite_master WHERE tbl_name IN (?,?,?,?,?)"
        " ORDER BY type,name",tables).fetchall()
    if not 1<=len(rows)<=64 or any(type(r[3]) is str and len(r[3])>8192 for r in rows):
        raise ValueError("schema budget")
    return _hash(SCHEMA+_canonical(rows))


def activation_subject(*,federation_id,count,head,migration_pin,schema_sha256,writer_keys):
    if (type(count) is not int or not 0<=count<=prior.MAX_EVENTS
            or not all(_pin(p) for p in (federation_id,head,migration_pin,schema_sha256))
            or (count==0)!=(head==prior.ZERO)):
        raise ValueError("invalid activation scope")
    return dict(version=1,scope="RIO-V32.0-RUNTIME-ACTIVATION",federation_id=federation_id,
        base_count=count,base_head_sha256=head,migration_sha256=migration_pin,
        schema_sha256=schema_sha256,writer_roster_sha256=roster(writer_keys),
        runtime="RIO-V32.0",go13="HOLD",authorization="DENY")


def permit_subject(*,activation_pin,federation_id,sequence,previous_head,kind,event_pin,
                   publication_head,writer_keys):
    end=prior.entry_pin(sequence,previous_head,kind,event_pin)
    if not all(_pin(p) for p in (activation_pin,federation_id,publication_head)):
        raise ValueError("invalid writer scope")
    return dict(version=1,scope="RIO-V32.0-WRITE-PERMIT",federation_id=federation_id,
        activation_sha256=activation_pin,sequence=sequence,previous_sha256=previous_head,
        kind=kind,event_sha256=event_pin,entry_sha256=end,publication_head_sha256=publication_head,
        writer_roster_sha256=roster(writer_keys),disposition="LEDGER_APPEND_ONLY",
        go13="HOLD",authorization="DENY")


def _state(db,config,issuer_keys,issuer_roster_pin,cancellation_keys,cancellation_roster_pin,
           authority_keys,authority_roster_pin,expected_migration_sha256,expected_count,expected_head,
           writer_keys,writer_roster_pin):
    c=prior._capture(config)
    groups=(issuer_keys,cancellation_keys,authority_keys,writer_keys)
    if any(type(g) is not dict for g in groups):
        raise ValueError("invalid runtime roles")
    keys,ck,ak,wk=map(dict,groups)
    context,history,issued,seen=prior._state(db,c,keys,issuer_roster_pin,
        expected_count,expected_head,ck,cancellation_roster_pin,ak,authority_roster_pin,
        expected_migration_sha256)
    prior._role(db,context,wk,writer_roster_pin)
    if any(set(wk)&set(g) or set(wk.values())&set(g.values()) for g in (keys,ck,ak)):
        raise ValueError("writer role reuse")
    return context,history,issued,seen,c,keys,ck,ak,wk


def _activation(db,state,migration_pin,expected_activation_sha256):
    context,history,*_=state
    wk=state[-1]
    rows=db.execute("SELECT id,pin,CASE WHEN length(raw)<=? THEN raw ELSE NULL END FROM main."
                    +ATTEST+" LIMIT 2",(MAX_PERMIT,)).fetchall()
    if len(rows)!=1 or rows[0][:2]!=(1,expected_activation_sha256):
        raise ValueError("activation pin divergence")
    _,pin,raw=rows[0]
    env=_envelope(raw,MAX_PERMIT)
    n=env["payload"]["base_count"]
    if type(n) is not int or not 0<=n<=len(history):
        raise ValueError("activation base count")
    base=history[n-1][0] if n else prior.ZERO
    expected=activation_subject(federation_id=context[0],count=n,head=base,
        migration_pin=migration_pin,schema_sha256=schema_pin(db),writer_keys=wk)
    verify_envelope(env,pin,wk,DOMAIN,expected)
    # Verify the exact permit set, including historical publication binding.
    permits=db.execute("SELECT seq,pin,CASE WHEN length(raw)<=? THEN raw ELSE NULL END FROM main."
        +PERMITS+" ORDER BY seq LIMIT ?",(MAX_PERMIT,prior.MAX_EVENTS+1)).fetchall()
    if len(permits)!=len(history)-n:
        raise ValueError("permit cardinality divergence")
    pub_heads={p[0] for p in context[1]}
    last_index=0
    pub_order={p[0]:i+1 for i,p in enumerate(context[1])}
    for i,(seq,permit_pin,permit_raw) in enumerate(permits,n+1):
        end,kind,event_pin,event_raw=history[i-1]
        previous=history[i-2][0] if i>1 else prior.ZERO
        env=_envelope(permit_raw,MAX_PERMIT)
        publication_head=env["payload"]["publication_head_sha256"]
        if type(seq) is not int or seq!=i or publication_head not in pub_heads:
            raise ValueError("permit sequence or publication")
        p=_envelope(event_raw,prior.MAX_BUNDLE)
        event_count=(p["payload"]["publication_count"] if kind=="ISSUE" else
            p["issuer"]["payload"]["observed_count"] if kind=="CANCEL" else p["publication_count"])
        if pub_order[publication_head]!=event_count or event_count<last_index:
            raise ValueError("permit publication divergence")
        last_index=event_count
        expected=permit_subject(activation_pin=expected_activation_sha256,
            federation_id=context[0],sequence=i,previous_head=previous,kind=kind,
            event_pin=event_pin,publication_head=publication_head,writer_keys=wk)
        if expected["entry_sha256"]!=end:
            raise ValueError("permit entry divergence")
        verify_envelope(env,permit_pin,wk,WRITE,expected)
    return n


def prepare_activation(*,db,**config):
    """Stage exact schema under a write transaction, then roll everything back."""
    if type(db) is not sqlite3.Connection or db.in_transaction:
        raise ValueError("invalid activation runtime")
    try:
        db.execute("BEGIN IMMEDIATE")
        state=_state(db,**config)
        _stage(db)
        return activation_subject(federation_id=state[0][0],count=config["expected_count"],
            head=config["expected_head"],migration_pin=config["expected_migration_sha256"],
            schema_sha256=schema_pin(db),writer_keys=state[-1])
    finally:
        if db.in_transaction:
            db.rollback()


def activate(*,db,activation_raw,expected_activation_sha256,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_RUNTIME"
    try:
        db.execute("BEGIN IMMEDIATE")
        state=_state(db,**config)
        _stage(db)
        expected=activation_subject(federation_id=state[0][0],count=config["expected_count"],
            head=config["expected_head"],migration_pin=config["expected_migration_sha256"],
            schema_sha256=schema_pin(db),writer_keys=state[-1])
        verify_envelope(_envelope(activation_raw,MAX_PERMIT),expected_activation_sha256,
                        state[-1],DOMAIN,expected)
        db.execute("INSERT INTO main."+ATTEST+" VALUES(1,?,?)",
                   (expected_activation_sha256,activation_raw))
        _activation(db,state,config["expected_migration_sha256"],expected_activation_sha256)
        db.commit()
        return True,ACTIVATED
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_RUNTIME_ACTIVATION"
    finally:
        if db.in_transaction:
            db.rollback()


def record(*,db,kind,raw,expected_sha256,permit_raw,expected_permit_sha256,
           expected_activation_sha256,**config):
    return _record(db=db,kind=kind,raw=raw,expected_sha256=expected_sha256,
        permit_raw=permit_raw,expected_permit_sha256=expected_permit_sha256,
        expected_activation_sha256=expected_activation_sha256,before_commit=None,**config)


def _record(*,db,kind,raw,expected_sha256,permit_raw,expected_permit_sha256,
            expected_activation_sha256,before_commit,**config):
    """Trusted internal extension point; never supplied by a wire request."""
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_RUNTIME",None
    installed=False
    try:
        if (type(raw) is not bytes or not 1<=len(raw)<=prior.MAX_BUNDLE
                or _hash(raw)!=expected_sha256 or not _pin(expected_sha256)):
            raise ValueError("invalid event")
        db.execute("BEGIN IMMEDIATE")
        state=_state(db,**config)
        context,history,issued,seen,c,keys,ck,ak,wk=state
        _activation(db,state,config["expected_migration_sha256"],expected_activation_sha256)
        seq=config["expected_count"]+1
        head=config["expected_head"]
        expected=permit_subject(activation_pin=expected_activation_sha256,
            federation_id=context[0],sequence=seq,previous_head=head,kind=kind,
            event_pin=expected_sha256,publication_head=context[1][-1][0],writer_keys=wk)
        verify_envelope(_envelope(permit_raw,MAX_PERMIT),expected_permit_sha256,wk,WRITE,expected)
        if kind=="ISSUE":
            p=prior._issue(raw,expected_sha256,context,c,keys,seq,head)
            if (issued is not None or p["publication_count"]!=len(context[1])
                    or seen&set(p["challenges"].values())):
                raise ValueError("invalid issue")
        elif kind=="CANCEL":
            if issued is None:
                raise ValueError("no pending issue")
            p=prior._cancel(raw,context,keys,ck,issued,history[-1][2],seq,head)
            if p["observed_count"]!=len(context[1]):
                raise ValueError("stale cancellation")
        elif kind=="CONSUME":
            if issued is None or issued["publication_count"]!=len(context[1]):
                raise ValueError("no current pending issue")
            prior._consume(raw,context,c,issued)
        else:
            raise ValueError("invalid event kind")
        end=expected["entry_sha256"]
        # One exact permit insert followed by one exact event insert.
        allowed=[("permit",seq,expected_permit_sha256,permit_raw),
                 ("event",seq,end,raw)]
        def gate(*args):
            if allowed and args==allowed[0]:
                allowed.pop(0)
                return 1
            return 0
        db.create_function(FUNCTION,4,gate)
        installed=True
        db.execute("INSERT INTO main."+PERMITS+" VALUES(?,?,?)",(seq,expected_permit_sha256,permit_raw))
        db.execute("INSERT INTO main."+prior.TABLE+" VALUES(?,?,?,?,?,?)",
                   (seq,head,kind,expected_sha256,end,raw))
        if allowed:
            raise ValueError("gate invocation missing")
        next_config=dict(config,expected_count=seq,expected_head=end)
        after=_state(db,**next_config)
        if after[1]!=history+[(end,kind,expected_sha256,raw)]:
            raise ValueError("runtime readback divergence")
        _activation(db,after,config["expected_migration_sha256"],expected_activation_sha256)
        if before_commit is not None:
            before_commit(after,end)
            if not db.in_transaction:
                raise ValueError("transaction boundary lost")
        db.commit()
        return True,{"ISSUE":prior.ISSUED,"CANCEL":prior.CANCELLED,"CONSUME":prior.CONSUMED}[kind],end
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_RUNTIME_WRITE",None
    finally:
        if db.in_transaction:
            db.rollback()
        if installed:
            db.create_function(FUNCTION,4,None)


def inspect(*,db,expected_activation_sha256,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_RUNTIME"
    try:
        db.execute("BEGIN")
        state=_state(db,**config)
        _activation(db,state,config["expected_migration_sha256"],expected_activation_sha256)
        return True,PASS
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_ATTESTED_RUNTIME"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args,**kwargs):
    return False
