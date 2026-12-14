"""RIO v31.7 signed challenge issuance and single consumption, HOLD only.

A separate ledger records ordered ISSUE / CONSUME events. Network retrieval
uses a bounded child process, not a thread left running after timeout.
Historical signature verification is not external timestamp or custody proof.
"""
import secrets
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from visitcard_v316_retrieval_ledger import (
    _capture, _context, _proof, bundle, MAX_BUNDLE, MAX_RECORDS, ZERO,
)
from visitcard_v315_receipt_retrieval import (
    _fetch, _verify_response, subject as response_subject, MAX_RESPONSE,
)
from visitcard_v311_governance_audit import _separate_historical
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v288_producer_journal import _hash
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

TABLE="rio_v317_challenge_events"
DOMAIN=b"PALACO-RIO-V317-CHALLENGE-ISSUE\x00"
CHECKPOINT=b"PALACO-RIO-V317-CHALLENGE-CHECKPOINT\x00"
ENTRY=b"PALACO-RIO-V317-CHALLENGE-ENTRY\x00"
MAX_ISSUE=8192
MAX_EVENTS=2*MAX_RECORDS
NETWORK_SECONDS=15
PASS="VERIFIED_CHALLENGE_ISSUANCE_HISTORY_HOLD"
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
            or kind!=("ISSUE" if sequence%2 else "CONSUME")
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


def _history(db,context,c,keys):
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
    history=[]
    for i,(seq,previous,kind,pin,end,raw) in enumerate(rows,1):
        if (type(seq) is not int or seq!=i or previous!=head
                or type(raw) is not bytes or _hash(raw)!=pin
                or entry_pin(i,head,kind,pin)!=end):
            raise ValueError("challenge chain divergence")
        if kind=="ISSUE":
            issued=_issue(raw,pin,context,c,keys,i,head)
            values=set(issued["challenges"].values())
            if issued["publication_count"]<=last_count or seen&values:
                raise ValueError("challenge replay")
            seen.update(values)
            last_count=issued["publication_count"]
        else:
            if issued is None:
                raise ValueError("consumption without issuance")
            _consume(raw,context,c,issued)
            issued=None
        head=end
        history.append((end,kind,pin,raw))
    return history,issued,seen


def _state(db,c,keys,issuer_roster_pin,expected_count,expected_head):
    if (type(expected_count) is not int or not 0<=expected_count<=MAX_EVENTS
            or not _pin(expected_head)):
        raise ValueError("invalid challenge anchors")
    context=_context(db,**c)
    _role(db,context,keys,issuer_roster_pin)
    history,issued,seen=_history(db,context,c,keys)
    head=history[-1][0] if history else ZERO
    if len(history)!=expected_count or head!=expected_head:
        raise ValueError("challenge head divergence")
    return context,history,issued,seen


def prepare(*,db,config,issuer_keys,issuer_roster_pin,expected_count,expected_head):
    """Generate an unsigned issuance subject. No network or storage yet."""
    if type(db) is not sqlite3.Connection or db.in_transaction:
        raise ValueError("invalid challenge runtime")
    c=_capture(config)
    keys=dict(issuer_keys) if type(issuer_keys) is dict else None
    try:
        db.execute("BEGIN")
        context,history,issued,seen=_state(db,c,keys,issuer_roster_pin,expected_count,expected_head)
        if issued is not None or len(history)>=MAX_EVENTS:
            raise ValueError("pending issue or capacity")
        challenges={n:secrets.token_hex(32) for n in sorted(c["archive_keys"])}
        if seen&set(challenges.values()):
            raise ValueError("challenge reuse")
        return _expected(context,c,keys,len(context[1]),expected_count+1,expected_head,challenges)
    finally:
        if db.in_transaction:
            db.rollback()


def record(*,db,config,issuer_keys,issuer_roster_pin,expected_count,expected_head,
           kind,raw,expected_sha256):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_CHALLENGE_RUNTIME",None
    try:
        if (type(raw) is not bytes or not 1<=len(raw)<=MAX_BUNDLE
                or not _pin(expected_sha256) or _hash(raw)!=expected_sha256
                or type(kind) is not str or kind not in ("ISSUE","CONSUME")):
            raise ValueError("invalid challenge event")
        c=_capture(config)
        keys=dict(issuer_keys) if type(issuer_keys) is dict else None
        db.execute("BEGIN IMMEDIATE")
        context,history,issued,seen=_state(db,c,keys,issuer_roster_pin,expected_count,expected_head)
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
        else:
            if issued is None or issued["publication_count"]!=len(context[1]):
                raise ValueError("no current pending issue")
            _consume(raw,context,c,issued)
        db.execute("CREATE TABLE IF NOT EXISTS main."+TABLE+
            " (seq INTEGER PRIMARY KEY,previous TEXT NOT NULL,kind TEXT NOT NULL,"
            "pin TEXT UNIQUE NOT NULL,entry_pin TEXT UNIQUE NOT NULL,raw BLOB NOT NULL)")
        for action in ("UPDATE","DELETE"):
            db.execute("CREATE TRIGGER IF NOT EXISTS main.rio_v317_no_"+action.lower()+
                " BEFORE "+action+" ON "+TABLE+" BEGIN SELECT RAISE(ABORT,'append only'); END")
        db.execute("INSERT INTO main."+TABLE+" VALUES(?,?,?,?,?,?)",
                   (seq,expected_head,kind,expected_sha256,end,raw))
        if _history(db,context,c,keys)[0]!=history+[(end,kind,expected_sha256,raw)]:
            raise ValueError("challenge readback")
        db.commit()
        return True,ISSUED if kind=="ISSUE" else CONSUMED,end
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_CHALLENGE_EVENT",None
    finally:
        if db.in_transaction:
            db.rollback()


def _transport(route,receipt_pin,challenge,deadline):
    remaining=deadline-time.monotonic()
    if remaining<=0:
        raise TimeoutError("network deadline")
    packet=_canonical(dict(route=route,receipt_pin=receipt_pin,challenge=challenge))
    # Trusted local worker, no shell, no database or private keys passed.
    # subprocess.run kills and waits for the child on TimeoutExpired.
    try:
        result=subprocess.run([sys.executable,"-E","-s",str(Path(__file__).resolve()),"--worker"],
            input=packet,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
            timeout=remaining,check=True)
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError("network deadline") from exc
    if time.monotonic()>=deadline:
        raise TimeoutError("network deadline")
    if type(result.stdout) is not bytes or not 1<=len(result.stdout)<=MAX_RESPONSE:
        raise ValueError("worker response size")
    return result.stdout


def _pending(db,c,keys,pin,count,head):
    db.execute("BEGIN")
    try:
        context,_,issued,_=_state(db,c,keys,pin,count,head)
        if issued is None or issued["publication_count"]!=len(context[1]):
            raise ValueError("no current pending issue")
        return issued,context[1][-1]
    finally:
        db.rollback()


def collect(*,db,config,issuer_keys,issuer_roster_pin,expected_count,expected_head):
    """Only registered pending challenges may trigger explicit readback."""
    if type(db) is not sqlite3.Connection or db.in_transaction:
        raise ValueError("invalid challenge runtime")
    c=_capture(config)
    keys=dict(issuer_keys) if type(issuer_keys) is dict else None
    issued,publication=_pending(db,c,keys,issuer_roster_pin,expected_count,expected_head)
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
    if _pending(db,c,keys,issuer_roster_pin,expected_count,expected_head)!=(issued,publication):
        raise ValueError("pending issue changed during retrieval")
    raw=bundle(federation_id=issued["federation_id"],publication_count=issued["publication_count"],
        head=end,bundle_pin=bpin,receipt_pin=rpin,routes_pin=c["expected_routes_sha256"],
        archive_roster_pin=c["archive_roster_pin"],responses=responses)
    return raw,_hash(raw)


def checkpoint_subject(*,federation_id,count,head,minimum_count,trusted_prefix_head,
                       publication_head,issuer_roster_pin,witness_keys,pending):
    if (type(count) is not int or type(minimum_count) is not int
            or not 1<=minimum_count<=count<=MAX_EVENTS
            or type(pending) is not bool or pending!=(count%2==1)
            or not all(_pin(p) for p in (federation_id,head,trusted_prefix_head,
                                        publication_head,issuer_roster_pin))
            or (count==minimum_count and head!=trusted_prefix_head)):
        raise ValueError("invalid challenge checkpoint")
    return dict(version=1,scope="RIO-V31.7-CHALLENGE-CHECKPOINT",
        federation_id=federation_id,count=count,head_sha256=head,
        minimum_count=minimum_count,trusted_prefix_sha256=trusted_prefix_head,
        publication_head_sha256=publication_head,issuer_roster_sha256=issuer_roster_pin,
        witness_roster_sha256=roster(witness_keys),pending=pending,
        consumed_count=count//2,go13="HOLD",authorization="DENY")


def inspect(*,db,config,issuer_keys,issuer_roster_pin,expected_count,expected_head,
            minimum_count,trusted_prefix_head,witness_keys,witness_roster_pin,
            checkpoint_raw,expected_checkpoint_sha256):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_CHALLENGE_RUNTIME"
    try:
        c=_capture(config)
        keys=dict(issuer_keys) if type(issuer_keys) is dict else None
        wk=dict(witness_keys) if type(witness_keys) is dict else None
        db.execute("BEGIN")
        context,history,issued,_=_state(db,c,keys,issuer_roster_pin,expected_count,expected_head)
        _role(db,context,wk,witness_roster_pin)
        if set(wk)&set(keys) or set(wk.values())&set(keys.values()):
            raise ValueError("issuer checkpoint role reuse")
        expected=checkpoint_subject(federation_id=context[0],count=expected_count,
            head=expected_head,minimum_count=minimum_count,trusted_prefix_head=trusted_prefix_head,
            publication_head=context[1][-1][0],issuer_roster_pin=issuer_roster_pin,
            witness_keys=wk,pending=issued is not None)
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


if __name__=="__main__":
    if sys.argv[1:]!=["--worker"]:
        raise SystemExit(2)
    raw=sys.stdin.buffer.read(4097)
    obj=_envelope(raw,4096)
    if set(obj)!={"route","receipt_pin","challenge"} or not all(
            _pin(obj[k]) for k in ("receipt_pin","challenge")):
        raise SystemExit(2)
    # Revalidate worker route in isolation (the parent already verifies the
    # pair and independently pinned route digest).
    from visitcard_v315_receipt_retrieval import HOST
    import ipaddress
    route=obj["route"]
    if (type(route) is not dict or set(route)!={"host","ipv4","spki_sha256"}
            or type(route["host"]) is not str or not HOST.fullmatch(route["host"])
            or not _pin(route["spki_sha256"])):
        raise SystemExit(2)
    ip=ipaddress.IPv4Address(route["ipv4"])
    if str(ip)!=route["ipv4"] or not ip.is_global or ip.is_multicast or ip.is_reserved:
        raise SystemExit(2)
    sys.stdout.buffer.write(_fetch(route,obj["receipt_pin"],obj["challenge"]))
