"""RIO v31.9 migrated challenge runtime with legacy writer exclusion, HOLD only.

A separate ledger records ordered ISSUE / CONSUME events. Network retrieval
uses a bounded child process, not a thread left running after timeout.
Historical signature verification is not external timestamp or custody proof.
"""
import secrets
import sqlite3
import time

from cryptography.exceptions import InvalidTag
from visitcard_v316_retrieval_ledger import (
    _capture, _context, _proof, bundle, MAX_BUNDLE, MAX_RECORDS, ZERO,
)
from visitcard_v315_receipt_retrieval import (
    _verify_response, subject as response_subject,
)
from visitcard_v311_governance_audit import _separate_historical
from visitcard_v317_challenge_ledger import _transport
from visitcard_v318_challenge_recovery import _history as legacy_history
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v288_producer_journal import _hash
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

LEGACY="rio_v317_challenge_events"
TABLE="rio_v319_challenge_events"
MIGRATION="rio_v319_runtime_migration"
MIGRATION_DOMAIN=b"PALACO-RIO-V319-RUNTIME-MIGRATION\x00"
MIGRATED="CHALLENGE_RUNTIME_MIGRATED_HOLD"
DOMAIN=b"PALACO-RIO-V317-CHALLENGE-ISSUE\x00"
CHECKPOINT=b"PALACO-RIO-V319-CHALLENGE-CHECKPOINT\x00"
CANCEL_ISSUER=b"PALACO-RIO-V318-CANCEL-ISSUER\x00"
CANCEL_WITNESS=b"PALACO-RIO-V318-CANCEL-WITNESS\x00"
CANCELLED="CHALLENGE_CANCELLED_HOLD"
REASONS=("NETWORK_INTERRUPTED","PUBLICATION_ADVANCED","OPERATOR_ABORT")
ENTRY=b"PALACO-RIO-V317-CHALLENGE-ENTRY\x00"
MAX_ISSUE=8192
MAX_EVENTS=2*MAX_RECORDS
NETWORK_SECONDS=15
PASS="VERIFIED_MIGRATED_CHALLENGE_RUNTIME_HOLD"
ISSUED="CHALLENGE_ISSUED_HOLD"
CONSUMED="CHALLENGE_CONSUMED_HOLD"
ALREADY="CHALLENGE_EVENT_ALREADY_RECORDED_HOLD"


def issue_subject(*,federation_id,publication_count,publication_head,bundle_pin,
                  receipt_pin,routes_pin,archive_roster_pin,issuer_keys,
                  challenges,sequence,previous_head):
    if (type(sequence) is not int or not 1<=sequence<=MAX_EVENTS or sequence%2!=1
            or type(publication_count) is not int or not 1<=publication_count<=MAX_RECORDS
            or not all(_pin(p) for p in (federation_id,publication_head,bundle_pin,
                receipt_pin,routes_pin,archive_roster_pin,previous_head))
            or (sequence==1)!=(previous_head==ZERO)
            or type(challenges) is not dict or len(challenges)!=2
            or any(type(n) is not str or not 1<=len(n)<=128 or "\x00" in n
                   or not _pin(p) for n,p in challenges.items())
            or len(set(challenges.values()))!=2):
        raise ValueError("invalid challenge issuance")
    return dict(version=1,scope="RIO-V31.7-CHALLENGE-ISSUE",
        federation_id=federation_id,publication_count=publication_count,
        publication_head_sha256=publication_head,bundle_sha256=bundle_pin,
        receipt_sha256=receipt_pin,routes_sha256=routes_pin,
        archive_roster_sha256=archive_roster_pin,issuer_roster_sha256=roster(issuer_keys),
        challenges=dict(challenges),sequence=sequence,previous_sha256=previous_head,
        disposition="READBACK_ONLY",go13="HOLD",authorization="DENY")


def entry_pin(sequence,previous,kind,pin):
    if (type(sequence) is not int or not 1<=sequence<=MAX_EVENTS
            or kind not in (("ISSUE",) if sequence%2 else ("CONSUME","CANCEL"))
            or not _pin(previous) or not _pin(pin)
            or (sequence==1)!=(previous==ZERO)):
        raise ValueError("invalid challenge entry")
    return _hash(ENTRY+_canonical([sequence,previous,kind,pin]))


def _role(db,context,keys,pin):
    if type(keys) is not dict or roster(keys)!=pin:
        raise ValueError("issuer roster divergence")
    _,_,ledger,bindings,roles=context
    if set(keys)&set(roles) or set(keys.values())&set(roles.values()):
        raise ValueError("challenge role reuse")
    _separate_historical(db,ledger,bindings,keys)


def _expected(context,c,keys,count,sequence,previous,challenges):
    federation,pubs,*_=context
    if type(count) is not int or not 1<=count<=len(pubs):
        raise ValueError("publication count")
    if type(challenges) is not dict or set(challenges)!=set(c["archive_keys"]):
        raise ValueError("challenge identity set")
    end,bpin,rpin,_,_,_=pubs[count-1]
    return issue_subject(federation_id=federation,publication_count=count,
        publication_head=end,bundle_pin=bpin,receipt_pin=rpin,
        routes_pin=c["expected_routes_sha256"],archive_roster_pin=c["archive_roster_pin"],
        issuer_keys=keys,challenges=challenges,sequence=sequence,previous_head=previous)


def _issue(raw,pin,context,c,keys,seq,head):
    env=_envelope(raw,MAX_ISSUE)
    p=env["payload"]
    expected=_expected(context,c,keys,p["publication_count"],seq,head,p["challenges"])
    verify_envelope(env,pin,keys,DOMAIN,expected)
    return expected


def _consume(raw,context,c,issued):
    count,_=_proof(raw,context[0],context[1],c["expected_routes_sha256"],
                  c["archive_keys"],c["archive_roster_pin"])
    obj=_envelope(raw,MAX_BUNDLE)
    if (count!=issued["publication_count"] or
            {n:r["payload"]["challenge"] for n,r in obj["responses"].items()}!=issued["challenges"]):
        raise ValueError("proof does not consume issued challenges")


def cancellation_subject(*,issued,issue_pin,previous_head,sequence,
                         observed_count,observed_head,reason,cancellation_keys):
    if (type(sequence) is not int or sequence!=issued["sequence"]+1
            or not all(_pin(p) for p in (issue_pin,previous_head,observed_head))
            or type(observed_count) is not int
            or not issued["publication_count"]<=observed_count<=MAX_RECORDS
            or type(reason) is not str or reason not in REASONS
            or (reason=="PUBLICATION_ADVANCED")!=(observed_count>issued["publication_count"])):
        raise ValueError("invalid cancellation subject")
    return dict(version=1,scope="RIO-V31.8-CHALLENGE-CANCEL",
        federation_id=issued["federation_id"],sequence=sequence,previous_sha256=previous_head,
        issue_sha256=issue_pin,publication_count=issued["publication_count"],
        publication_head_sha256=issued["publication_head_sha256"],
        observed_count=observed_count,observed_head_sha256=observed_head,
        challenges=issued["challenges"],issuer_roster_sha256=issued["issuer_roster_sha256"],
        cancellation_roster_sha256=roster(cancellation_keys),reason=reason,
        disposition="PERMANENTLY_REVOKED",go13="HOLD",authorization="DENY")


def _cancel(raw,context,keys,ck,issued,issue_pin,seq,head):
    env=_envelope(raw,MAX_ISSUE)
    if set(env)!={"issuer","cancellation"}:
        raise ValueError("cancellation envelope")
    p=env["issuer"]["payload"]
    count=p["observed_count"]
    if type(count) is not int or not 1<=count<=len(context[1]):
        raise ValueError("cancellation observation")
    expected=cancellation_subject(issued=issued,issue_pin=issue_pin,
        previous_head=head,sequence=seq,observed_count=count,
        observed_head=context[1][count-1][0],reason=p["reason"],cancellation_keys=ck)
    for label,group,domain in (("issuer",keys,CANCEL_ISSUER),
                               ("cancellation",ck,CANCEL_WITNESS)):
        item=env[label]
        verify_envelope(item,_hash(_canonical(item)),group,domain,expected)
    return expected


def _history(db,context,c,keys,ck):
    obj=db.execute("SELECT type FROM main.sqlite_master WHERE name=?",(TABLE,)).fetchall()
    if not obj:
        return [],None,set()
    if obj!=[("table",)]:
        raise ValueError("invalid challenge storage")
    rows=db.execute("SELECT seq,previous,kind,pin,entry_pin,"
        "CASE WHEN length(raw)<=? THEN raw ELSE NULL END FROM main."+TABLE+
        " ORDER BY seq LIMIT ?",(MAX_BUNDLE,MAX_EVENTS+1)).fetchall()
    if len(rows)>MAX_EVENTS:
        raise ValueError("challenge history capacity")
    head=ZERO
    issued=None
    seen=set()
    last_count=0
    last_kind=None
    history=[]
    for i,(seq,previous,kind,pin,end,raw) in enumerate(rows,1):
        if (type(seq) is not int or seq!=i or previous!=head
                or type(raw) is not bytes or _hash(raw)!=pin
                or entry_pin(i,head,kind,pin)!=end):
            raise ValueError("challenge chain divergence")
        if kind=="ISSUE":
            issued=_issue(raw,pin,context,c,keys,i,head)
            values=set(issued["challenges"].values())
            if (issued["publication_count"]<last_count
                    or (issued["publication_count"]==last_count and last_kind!="CANCEL")
                    or seen&values):
                raise ValueError("challenge replay")
            seen.update(values)
            last_count=issued["publication_count"]
        else:
            if issued is None:
                raise ValueError("consumption without issuance")
            if kind=="CANCEL":
                cancelled=_cancel(raw,context,keys,ck,issued,history[-1][2],i,head)
                last_count=cancelled["observed_count"]
            else:
                _consume(raw,context,c,issued)
            issued=None
        last_kind=kind
        head=end
        history.append((end,kind,pin,raw))
    return history,issued,seen


def migration_subject(*,federation_id,count,head,issuer_roster_pin,cancellation_roster_pin,
                      authority_keys):
    if (type(count) is not int or not 0<=count<=MAX_EVENTS
            or not all(_pin(p) for p in (federation_id,head,issuer_roster_pin,cancellation_roster_pin))
            or (count==0)!=(head==ZERO)):
        raise ValueError("invalid migration scope")
    return dict(version=1,scope="RIO-V31.9-RUNTIME-MIGRATION",federation_id=federation_id,
        legacy_count=count,legacy_head_sha256=head,issuer_roster_sha256=issuer_roster_pin,
        cancellation_roster_sha256=cancellation_roster_pin,
        authority_roster_sha256=roster(authority_keys),legacy_writer="FROZEN",
        target_runtime="RIO-V31.9",go13="HOLD",authorization="DENY")


def _schema(db):
    # Check exact persistent trigger definitions, not merely their names.
    # This guards ordinary legacy writers, not hostile administrators.
    for table in (LEGACY,TABLE,MIGRATION):
        if db.execute("SELECT type FROM main.sqlite_master WHERE name=?",(table,)).fetchall()!=[("table",)]:
            raise ValueError("migration table missing")
    for name,sql in _guards():
        actual=db.execute("SELECT sql FROM main.sqlite_master WHERE type='trigger' AND name=?",(name,)).fetchall()
        if actual!=[(sql,)]:
            raise ValueError("runtime guard divergence")


def _guards():
    for table,actions in ((LEGACY,("INSERT","UPDATE","DELETE")),
                          (TABLE,("UPDATE","DELETE")),
                          (MIGRATION,("INSERT","UPDATE","DELETE"))):
        for action in actions:
            name=table+"_freeze_"+action.lower()
            sql=("CREATE TRIGGER "+name+" BEFORE "+action+" ON "+table+
                 " BEGIN SELECT RAISE(ABORT,'constitutionally frozen'); END")
            yield name,sql


def _migration(db,context,c,keys,ck,authority_keys,authority_roster_pin,expected_migration_sha256):
    _role(db,context,authority_keys,authority_roster_pin)
    if any(set(authority_keys)&set(g) or set(authority_keys.values())&set(g.values()) for g in (keys,ck)):
        raise ValueError("migration role reuse")
    _schema(db)
    rows=db.execute("SELECT pin,CASE WHEN length(raw)<=? THEN raw ELSE NULL END FROM main."+MIGRATION+
                    " LIMIT 2",(MAX_ISSUE,)).fetchall()
    if len(rows)!=1 or rows[0][0]!=expected_migration_sha256:
        raise ValueError("migration pin divergence")
    pin,raw=rows[0]
    old=legacy_history(db,context,c,keys,ck)[0]
    head=old[-1][0] if old else ZERO
    expected=migration_subject(federation_id=context[0],count=len(old),head=head,
        issuer_roster_pin=roster(keys),cancellation_roster_pin=roster(ck),authority_keys=authority_keys)
    verify_envelope(_envelope(raw,MAX_ISSUE),pin,authority_keys,MIGRATION_DOMAIN,expected)
    current=_history(db,context,c,keys,ck)[0]
    if current[:len(old)]!=old:
        raise ValueError("migrated prefix divergence")
    return current


def migrate(*,db,config,issuer_keys,issuer_roster_pin,cancellation_keys,cancellation_roster_pin,
            authority_keys,authority_roster_pin,expected_count,expected_head,
            migration_raw,expected_migration_sha256):
    """Atomically freeze legacy history and copy its exact verified prefix."""
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_MIGRATION_RUNTIME"
    try:
        c=_capture(config)
        keys,ck,ak=map(dict,(issuer_keys,cancellation_keys,authority_keys))
        if (type(expected_count) is not int or not 0<=expected_count<=MAX_EVENTS
                or not _pin(expected_head) or not _pin(expected_migration_sha256)):
            raise ValueError("migration anchors")
        db.execute("BEGIN IMMEDIATE")
        context=_context(db,**c)
        for group,pin in ((keys,issuer_roster_pin),(ck,cancellation_roster_pin),(ak,authority_roster_pin)):
            _role(db,context,group,pin)
        if any(set(a)&set(b) or set(a.values())&set(b.values()) for a,b in
               ((keys,ck),(keys,ak),(ck,ak))):
            raise ValueError("migration role reuse")
        existing=db.execute("SELECT name FROM main.sqlite_master WHERE name IN (?,?)",(TABLE,MIGRATION)).fetchall()
        if existing:
            current=_migration(db,context,c,keys,ck,ak,authority_roster_pin,expected_migration_sha256)
            old=legacy_history(db,context,c,keys,ck)[0]
            if len(old)!=expected_count or (old[-1][0] if old else ZERO)!=expected_head:
                raise ValueError("migration retry divergence")
            db.commit()
            return True,MIGRATED
        old=legacy_history(db,context,c,keys,ck)[0]
        if len(old)!=expected_count or (old[-1][0] if old else ZERO)!=expected_head:
            raise ValueError("legacy anchor divergence")
        expected=migration_subject(federation_id=context[0],count=expected_count,head=expected_head,
            issuer_roster_pin=issuer_roster_pin,cancellation_roster_pin=cancellation_roster_pin,authority_keys=ak)
        verify_envelope(_envelope(migration_raw,MAX_ISSUE),expected_migration_sha256,
                        ak,MIGRATION_DOMAIN,expected)
        schema=" (seq INTEGER PRIMARY KEY,previous TEXT NOT NULL,kind TEXT NOT NULL," \
               "pin TEXT UNIQUE NOT NULL,entry_pin TEXT UNIQUE NOT NULL,raw BLOB NOT NULL)"
        db.execute("CREATE TABLE IF NOT EXISTS main."+LEGACY+schema)
        db.execute("CREATE TABLE main."+TABLE+schema)
        db.execute("INSERT INTO main."+TABLE+" SELECT seq,previous,kind,pin,entry_pin,raw FROM main."+LEGACY)
        db.execute("CREATE TABLE main."+MIGRATION+" (pin TEXT PRIMARY KEY NOT NULL,raw BLOB NOT NULL)")
        db.execute("INSERT INTO main."+MIGRATION+" VALUES(?,?)",(expected_migration_sha256,migration_raw))
        for _,sql in _guards():
            db.execute(sql)
        if _migration(db,context,c,keys,ck,ak,authority_roster_pin,expected_migration_sha256)!=old:
            raise ValueError("migration readback divergence")
        db.commit()
        return True,MIGRATED
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_CONSTITUTIONAL_MIGRATION"
    finally:
        if db.in_transaction:
            db.rollback()


def _state(db,c,keys,issuer_roster_pin,expected_count,expected_head,ck,cancellation_roster_pin,
           authority_keys,authority_roster_pin,expected_migration_sha256):
    if (type(expected_count) is not int or not 0<=expected_count<=MAX_EVENTS
            or not _pin(expected_head)):
        raise ValueError("invalid challenge anchors")
    context=_context(db,**c)
    _role(db,context,keys,issuer_roster_pin)
    _role(db,context,ck,cancellation_roster_pin)
    if set(keys)&set(ck) or set(keys.values())&set(ck.values()):
        raise ValueError("cancellation role reuse")
    _migration(db,context,c,keys,ck,authority_keys,authority_roster_pin,expected_migration_sha256)
    history,issued,seen=_history(db,context,c,keys,ck)
    head=history[-1][0] if history else ZERO
    if len(history)!=expected_count or head!=expected_head:
        raise ValueError("challenge head divergence")
    return context,history,issued,seen


def prepare(*,db,config,issuer_keys,issuer_roster_pin,expected_count,expected_head,
            cancellation_keys,cancellation_roster_pin,authority_keys,authority_roster_pin,expected_migration_sha256):
    """Generate an unsigned issuance subject. No network or storage yet."""
    if type(db) is not sqlite3.Connection or db.in_transaction:
        raise ValueError("invalid challenge runtime")
    c=_capture(config)
    keys=dict(issuer_keys) if type(issuer_keys) is dict else None
    ck=dict(cancellation_keys) if type(cancellation_keys) is dict else None
    try:
        db.execute("BEGIN")
        context,history,issued,seen=_state(db,c,keys,issuer_roster_pin,expected_count,expected_head,ck,cancellation_roster_pin,authority_keys,authority_roster_pin,expected_migration_sha256)
        if issued is not None or len(history)>=MAX_EVENTS:
            raise ValueError("pending issue or capacity")
        if history and history[-1][1]=="CONSUME" and _envelope(history[-1][3],MAX_BUNDLE)["publication_count"]>=len(context[1]):
            raise ValueError("publication already consumed")
        challenges={n:secrets.token_hex(32) for n in sorted(c["archive_keys"])}
        if seen&set(challenges.values()):
            raise ValueError("challenge reuse")
        return _expected(context,c,keys,len(context[1]),expected_count+1,expected_head,challenges)
    finally:
        if db.in_transaction:
            db.rollback()


def record(*,db,config,issuer_keys,issuer_roster_pin,expected_count,expected_head,
           cancellation_keys,cancellation_roster_pin,authority_keys,authority_roster_pin,expected_migration_sha256,
           kind,raw,expected_sha256):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_CHALLENGE_RUNTIME",None
    try:
        if (type(raw) is not bytes or not 1<=len(raw)<=MAX_BUNDLE
                or not _pin(expected_sha256) or _hash(raw)!=expected_sha256
                or type(kind) is not str or kind not in ("ISSUE","CONSUME","CANCEL")):
            raise ValueError("invalid challenge event")
        c=_capture(config)
        keys=dict(issuer_keys) if type(issuer_keys) is dict else None
        ck=dict(cancellation_keys) if type(cancellation_keys) is dict else None
        db.execute("BEGIN IMMEDIATE")
        context,history,issued,seen=_state(db,c,keys,issuer_roster_pin,expected_count,expected_head,ck,cancellation_roster_pin,authority_keys,authority_roster_pin,expected_migration_sha256)
        if history and history[-1][1:]==(kind,expected_sha256,raw):
            db.commit()
            return True,ALREADY,expected_head
        seq=expected_count+1
        end=entry_pin(seq,expected_head,kind,expected_sha256)
        if kind=="ISSUE":
            p=_issue(raw,expected_sha256,context,c,keys,seq,expected_head)
            if (issued is not None or p["publication_count"]!=len(context[1])
                    or seen&set(p["challenges"].values())):
                raise ValueError("invalid new issue")
        elif kind=="CANCEL":
            if issued is None:
                raise ValueError("no pending issue")
            cancelled=_cancel(raw,context,keys,ck,issued,history[-1][2],seq,expected_head)
            if cancelled["observed_count"]!=len(context[1]):
                raise ValueError("stale cancellation observation")
        else:
            if issued is None or issued["publication_count"]!=len(context[1]):
                raise ValueError("no current pending issue")
            _consume(raw,context,c,issued)
        db.execute("INSERT INTO main."+TABLE+" VALUES(?,?,?,?,?,?)",
                   (seq,expected_head,kind,expected_sha256,end,raw))
        if _migration(db,context,c,keys,ck,authority_keys,authority_roster_pin,expected_migration_sha256)!=history+[(end,kind,expected_sha256,raw)]:
            raise ValueError("challenge readback")
        db.commit()
        return True,{"ISSUE":ISSUED,"CONSUME":CONSUMED,"CANCEL":CANCELLED}[kind],end
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_CHALLENGE_EVENT",None
    finally:
        if db.in_transaction:
            db.rollback()


def prepare_cancellation(*,db,config,issuer_keys,issuer_roster_pin,expected_count,
                         expected_head,cancellation_keys,cancellation_roster_pin,authority_keys,authority_roster_pin,
                         expected_migration_sha256,reason):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        raise ValueError("invalid cancellation runtime")
    c=_capture(config)
    keys=dict(issuer_keys) if type(issuer_keys) is dict else None
    ck=dict(cancellation_keys) if type(cancellation_keys) is dict else None
    try:
        db.execute("BEGIN")
        context,history,issued,_=_state(db,c,keys,issuer_roster_pin,expected_count,
                                      expected_head,ck,cancellation_roster_pin,authority_keys,authority_roster_pin,expected_migration_sha256)
        if issued is None:
            raise ValueError("no pending issue")
        return cancellation_subject(issued=issued,issue_pin=history[-1][2],
            previous_head=expected_head,sequence=expected_count+1,
            observed_count=len(context[1]),observed_head=context[1][-1][0],
            reason=reason,cancellation_keys=ck)
    finally:
        if db.in_transaction:
            db.rollback()


def _pending(db,c,keys,pin,count,head,ck,cancellation_roster_pin,authority_keys,authority_roster_pin,expected_migration_sha256):
    db.execute("BEGIN")
    try:
        context,_,issued,_=_state(db,c,keys,pin,count,head,ck,cancellation_roster_pin,authority_keys,authority_roster_pin,expected_migration_sha256)
        if issued is None or issued["publication_count"]!=len(context[1]):
            raise ValueError("no current pending issue")
        return issued,context[1][-1]
    finally:
        db.rollback()


def collect(*,db,config,issuer_keys,issuer_roster_pin,expected_count,expected_head,
            cancellation_keys,cancellation_roster_pin,authority_keys,authority_roster_pin,expected_migration_sha256):
    """Only registered pending challenges may trigger explicit readback."""
    if type(db) is not sqlite3.Connection or db.in_transaction:
        raise ValueError("invalid challenge runtime")
    c=_capture(config)
    keys=dict(issuer_keys) if type(issuer_keys) is dict else None
    ck=dict(cancellation_keys) if type(cancellation_keys) is dict else None
    issued,publication=_pending(db,c,keys,issuer_roster_pin,expected_count,expected_head,ck,cancellation_roster_pin,authority_keys,authority_roster_pin,expected_migration_sha256)
    end,bpin,rpin,_,receipt,_=publication
    deadline=time.monotonic()+NETWORK_SECONDS
    responses={}
    for name in sorted(c["routes"]):
        challenge=issued["challenges"][name]
        raw=_transport(c["routes"][name],rpin,challenge,deadline)
        expected=response_subject(name=name,challenge=challenge,federation_id=issued["federation_id"],
            head=end,bundle_pin=bpin,receipt_pin=rpin,routes_pin=c["expected_routes_sha256"])
        _verify_response(raw,expected,c["archive_keys"][name],receipt)
        responses[name]=raw
    if time.monotonic()>=deadline:
        raise TimeoutError("network deadline")
    if _pending(db,c,keys,issuer_roster_pin,expected_count,expected_head,ck,cancellation_roster_pin,authority_keys,authority_roster_pin,expected_migration_sha256)!=(issued,publication):
        raise ValueError("pending issue changed during retrieval")
    raw=bundle(federation_id=issued["federation_id"],publication_count=issued["publication_count"],
        head=end,bundle_pin=bpin,receipt_pin=rpin,routes_pin=c["expected_routes_sha256"],
        archive_roster_pin=c["archive_roster_pin"],responses=responses)
    return raw,_hash(raw)


def checkpoint_subject(*,federation_id,count,head,minimum_count,trusted_prefix_head,
                       publication_head,issuer_roster_pin,witness_keys,pending,cancellation_roster_pin,
                       cancelled_count,migration_pin):
    if (type(count) is not int or type(minimum_count) is not int
            or not 1<=minimum_count<=count<=MAX_EVENTS
            or type(pending) is not bool or pending!=(count%2==1)
            or type(cancelled_count) is not int or not 0<=cancelled_count<=count//2
            or not all(_pin(p) for p in (federation_id,head,trusted_prefix_head,
                                        publication_head,issuer_roster_pin,cancellation_roster_pin,migration_pin))
            or (count==minimum_count and head!=trusted_prefix_head)):
        raise ValueError("invalid challenge checkpoint")
    return dict(version=1,scope="RIO-V31.9-CHALLENGE-CHECKPOINT",
        federation_id=federation_id,count=count,head_sha256=head,
        minimum_count=minimum_count,trusted_prefix_sha256=trusted_prefix_head,
        publication_head_sha256=publication_head,issuer_roster_sha256=issuer_roster_pin,
        witness_roster_sha256=roster(witness_keys),pending=pending,
        cancellation_roster_sha256=cancellation_roster_pin,cancelled_count=cancelled_count,
        migration_sha256=migration_pin,
        consumed_count=count//2-cancelled_count,go13="HOLD",authorization="DENY")


def inspect(*,db,config,issuer_keys,issuer_roster_pin,expected_count,expected_head,
            cancellation_keys,cancellation_roster_pin,authority_keys,authority_roster_pin,expected_migration_sha256,
            minimum_count,trusted_prefix_head,witness_keys,witness_roster_pin,
            checkpoint_raw,expected_checkpoint_sha256):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_CHALLENGE_RUNTIME"
    try:
        c=_capture(config)
        keys=dict(issuer_keys) if type(issuer_keys) is dict else None
        ck=dict(cancellation_keys) if type(cancellation_keys) is dict else None
        wk=dict(witness_keys) if type(witness_keys) is dict else None
        db.execute("BEGIN")
        context,history,issued,_=_state(db,c,keys,issuer_roster_pin,expected_count,expected_head,ck,cancellation_roster_pin,authority_keys,authority_roster_pin,expected_migration_sha256)
        _role(db,context,wk,witness_roster_pin)
        if any(set(wk)&set(g) or set(wk.values())&set(g.values()) for g in (keys,ck,authority_keys)):
            raise ValueError("issuer checkpoint role reuse")
        expected=checkpoint_subject(federation_id=context[0],count=expected_count,
            head=expected_head,minimum_count=minimum_count,trusted_prefix_head=trusted_prefix_head,
            publication_head=context[1][-1][0],issuer_roster_pin=issuer_roster_pin,
            witness_keys=wk,pending=issued is not None,cancellation_roster_pin=cancellation_roster_pin,
            cancelled_count=sum(row[1]=="CANCEL" for row in history),migration_pin=expected_migration_sha256)
        verify_envelope(_envelope(checkpoint_raw,MAX_ISSUE),expected_checkpoint_sha256,
                        wk,CHECKPOINT,expected)
        if history[minimum_count-1][0]!=trusted_prefix_head:
            raise ValueError("challenge prefix divergence")
        return True,PASS
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_CHALLENGE_HISTORY"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args,**kwargs):
    return False

