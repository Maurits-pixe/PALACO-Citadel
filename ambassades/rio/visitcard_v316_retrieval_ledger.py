"""RIO v31.6 durable historical retrieval proofs; informational HOLD.

A historical signed response is not a fresh retrieval or a retention
guarantee. Persist only public receipt evidence, no secret keys.
"""
import http.client
import secrets
import sqlite3
import time

from cryptography.exceptions import InvalidTag
from visitcard_v315_receipt_retrieval import (
    _snapshot, _fetch, _verify_response, route_pin, subject as response_subject,
    MAX_RESPONSE,
)
from visitcard_v314_evidence_publication import _current, _history, MAX_RECORDS as MAX_PUBLICATIONS
from visitcard_v313_blocker_evidence import _source
from visitcard_v311_governance_audit import _separate_historical
from visitcard_v285_consistent_custody_source_replay import _capture_consistent, _thaw
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v288_producer_journal import _hash
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

TABLE="rio_v316_retrieval_proofs"
DOMAIN=b"PALACO-RIO-V316-CUSTODY-CHECKPOINT\x00"
ENTRY=b"PALACO-RIO-V316-RETRIEVAL-ENTRY\x00"
ZERO="0"*64
MAX_RECORDS=64
MAX_BUNDLE=2*MAX_RESPONSE+4096
MAX_CHECKPOINT=8192
ACCEPTANCE_SECONDS=15
PASS="VERIFIED_HISTORICAL_RETRIEVAL_LEDGER_INFORMATIONAL_HOLD"
RECORDED="RETRIEVAL_PROOF_RECORDED_HOLD"
ALREADY="RETRIEVAL_PROOF_ALREADY_RECORDED_HOLD"


def bundle(*,federation_id,publication_count,head,bundle_pin,receipt_pin,routes_pin,
           archive_roster_pin,responses):
    if (type(publication_count) is not int or not 1<=publication_count<=MAX_PUBLICATIONS
            or not all(_pin(p) for p in (federation_id,head,bundle_pin,receipt_pin,
                                         routes_pin,archive_roster_pin))
            or type(responses) is not dict or len(responses)!=2):
        raise ValueError("invalid retrieval bundle")
    raw=_canonical(dict(version=1,scope="RIO-V31.6-HISTORICAL-RETRIEVAL",
        federation_id=federation_id,publication_count=publication_count,
        publication_head_sha256=head,bundle_sha256=bundle_pin,receipt_sha256=receipt_pin,
        routes_sha256=routes_pin,archive_roster_sha256=archive_roster_pin,
        responses={n:_envelope(r,MAX_RESPONSE) for n,r in responses.items()},
        disposition="HISTORICAL_ONLY",go13="HOLD",authorization="DENY"))
    if len(raw)>MAX_BUNDLE:
        raise ValueError("retrieval bundle capacity")
    return raw


def collect(*,db,publication,routes,expected_routes_sha256,archive_keys,archive_roster_pin):
    """Explicit network read; no database write. Raises on any refusal.

    Acceptance deadline checks do not forcibly interrupt blocking I/O.
    """
    if type(db) is not sqlite3.Connection or db.in_transaction:
        raise ValueError("invalid retrieval runtime")
    config=_thaw(_capture_consistent(dict(publication=publication,routes=routes,
        expected_routes_sha256=expected_routes_sha256,archive_keys=archive_keys,
        archive_roster_pin=archive_roster_pin)))
    before=_snapshot(db,**config)
    federation,head,bpin,rpin,receipt=before
    deadline=time.monotonic()+ACCEPTANCE_SECONDS
    seen=set()
    responses={}
    for name in sorted(config["routes"]):
        if time.monotonic()>=deadline:
            raise TimeoutError("retrieval acceptance deadline")
        challenge=secrets.token_hex(32)
        if challenge in seen:
            raise ValueError("duplicate challenge")
        seen.add(challenge)
        expected=response_subject(name=name,challenge=challenge,federation_id=federation,
            head=head,bundle_pin=bpin,receipt_pin=rpin,routes_pin=expected_routes_sha256)
        raw=_fetch(config["routes"][name],rpin,challenge)
        if time.monotonic()>=deadline:
            raise TimeoutError("retrieval acceptance deadline")
        _verify_response(raw,expected,config["archive_keys"][name],receipt)
        responses[name]=raw
    if _snapshot(db,**config)!=before:
        raise ValueError("publication changed during retrieval")
    raw=bundle(federation_id=federation,publication_count=config["publication"]["expected_count"],
        head=head,bundle_pin=bpin,receipt_pin=rpin,routes_pin=expected_routes_sha256,
        archive_roster_pin=archive_roster_pin,responses=responses)
    return raw,_hash(raw)


def entry_pin(sequence,previous,proof_pin):
    if (type(sequence) is not int or not 1<=sequence<=MAX_RECORDS
            or not all(_pin(p) for p in (previous,proof_pin))
            or (sequence==1)!=(previous==ZERO)):
        raise ValueError("invalid retrieval entry")
    return _hash(ENTRY+_canonical([sequence,previous,proof_pin]))


def subject(*,federation_id,count,head,minimum_count,trusted_prefix_head,
            latest_proof_pin,publication_head,routes_pin,archive_roster_pin,witness_keys):
    if (type(count) is not int or type(minimum_count) is not int
            or not 1<=minimum_count<=count<=MAX_RECORDS
            or not all(_pin(p) for p in (federation_id,head,trusted_prefix_head,
                latest_proof_pin,publication_head,routes_pin,archive_roster_pin))
            or (count==minimum_count and head!=trusted_prefix_head)):
        raise ValueError("invalid retrieval checkpoint")
    return dict(version=1,scope="RIO-V31.6-CUSTODY-CHECKPOINT",
        federation_id=federation_id,count=count,head_sha256=head,
        minimum_count=minimum_count,trusted_prefix_sha256=trusted_prefix_head,
        latest_proof_sha256=latest_proof_pin,publication_head_sha256=publication_head,
        routes_sha256=routes_pin,archive_roster_sha256=archive_roster_pin,
        witness_roster_sha256=roster(witness_keys),disposition="HISTORICAL_ONLY",
        go13="HOLD",authorization="DENY")


def _context(db,publication,routes,expected_routes_sha256,archive_keys,archive_roster_pin):
    if type(publication) is not dict or "db" in publication:
        raise ValueError("invalid publication")
    p=publication
    n,m=p["expected_count"],p["minimum_count"]
    if (type(n) is not int or type(m) is not int or not 1<=m<=n<=MAX_PUBLICATIONS
            or not all(_pin(v) for v in (p["expected_head"],p["trusted_prefix_head"],
                                         p["expected_latest_receipt_sha256"]))):
        raise ValueError("publication anchors")
    c,pk,raw=_current(db,p["config"],p["publisher_keys"],p["publisher_roster_pin"])
    history=_history(db,c,pk)
    if (len(history)!=n or history[-1][0]!=p["expected_head"]
            or history[m-1][0]!=p["trusted_prefix_head"]
            or history[-1][2]!=p["expected_latest_receipt_sha256"] or history[-1][3]!=raw):
        raise ValueError("publication divergence")
    if (route_pin(routes)!=expected_routes_sha256 or roster(archive_keys)!=archive_roster_pin
            or set(routes)!=set(archive_keys)):
        raise ValueError("archive anchors")
    source,report,bindings,roles=_source(db,c["source"])
    for group in (pk,c["attestor_keys"],c["checkpoint_keys"],archive_keys):
        if set(group)&set(roles) or set(group.values())&set(roles.values()):
            raise ValueError("custody role reuse")
        roles.update(group)
    _separate_historical(db,source["ledger"],bindings,archive_keys)
    return report["federation_id"],history,source["ledger"],bindings,roles


def _proof(raw,federation,history,routes_pin,archive_keys,archive_roster_pin):
    obj=_envelope(raw,MAX_BUNDLE)
    count=obj["publication_count"]
    if type(count) is not int or not 1<=count<=len(history):
        raise ValueError("historical publication count")
    head,bpin,rpin,_,receipt,_=history[count-1]
    responses=obj["responses"]
    if type(responses) is not dict or set(responses)!=set(archive_keys):
        raise ValueError("retrieval response set")
    encoded={n:_canonical(r) for n,r in responses.items()}
    expected=bundle(federation_id=federation,publication_count=count,head=head,
        bundle_pin=bpin,receipt_pin=rpin,routes_pin=routes_pin,
        archive_roster_pin=archive_roster_pin,responses=encoded)
    if expected!=raw:
        raise ValueError("historical retrieval scope")
    challenges=set()
    for name,response in encoded.items():
        challenge=responses[name]["payload"]["challenge"]
        if not _pin(challenge) or challenge in challenges:
            raise ValueError("retrieval challenge divergence")
        challenges.add(challenge)
        expected=response_subject(name=name,challenge=challenge,federation_id=federation,
            head=head,bundle_pin=bpin,receipt_pin=rpin,routes_pin=routes_pin)
        _verify_response(response,expected,archive_keys[name],receipt)
    return count,challenges


def _rows(db,context,config):
    objects=db.execute("SELECT type FROM main.sqlite_master WHERE name=?",(TABLE,)).fetchall()
    if not objects:
        return [],set()
    if objects!=[("table",)]:
        raise ValueError("invalid retrieval storage")
    rows=db.execute("SELECT seq,previous,entry_pin,proof_pin,"
        "CASE WHEN length(proof)<=? THEN proof ELSE NULL END FROM main."+TABLE+
        " ORDER BY seq LIMIT ?",(MAX_BUNDLE,MAX_RECORDS+1)).fetchall()
    if len(rows)>MAX_RECORDS:
        raise ValueError("retrieval capacity")
    history=[]
    seen=set()
    head=ZERO
    previous_count=0
    federation,publications,*_=context
    for i,(seq,previous,end,pin,raw) in enumerate(rows,1):
        if (type(seq) is not int or seq!=i or previous!=head
                or type(raw) is not bytes or _hash(raw)!=pin or entry_pin(i,head,pin)!=end):
            raise ValueError("retrieval chain divergence")
        count,challenges=_proof(raw,federation,publications,config["expected_routes_sha256"],
            config["archive_keys"],config["archive_roster_pin"])
        if count<=previous_count or seen&challenges:
            raise ValueError("historical retrieval replay")
        seen.update(challenges)
        history.append((end,pin,raw,count))
        head,previous_count=end,count
    return history,seen


def _capture(config):
    if type(config) is not dict or set(config)!={"publication","routes","expected_routes_sha256",
                                               "archive_keys","archive_roster_pin"}:
        raise ValueError("invalid retrieval configuration")
    return _thaw(_capture_consistent(config))


def record(*,db,config,proof_raw,expected_proof_sha256,expected_count,expected_head):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_RETRIEVAL_LEDGER_RUNTIME",None
    try:
        if (type(expected_count) is not int or not 0<=expected_count<=MAX_RECORDS
                or not _pin(expected_head) or not _pin(expected_proof_sha256)
                or type(proof_raw) is not bytes or not 1<=len(proof_raw)<=MAX_BUNDLE
                or _hash(proof_raw)!=expected_proof_sha256):
            raise ValueError("retrieval entry anchors")
        c=_capture(config)
        db.execute("BEGIN IMMEDIATE")
        context=_context(db,**c)
        history,seen=_rows(db,context,c)
        head=history[-1][0] if history else ZERO
        if len(history)!=expected_count or head!=expected_head:
            return False,"RETRIEVAL_LEDGER_HEAD_DIVERGENCE",None
        if history and history[-1][1:3]==(expected_proof_sha256,proof_raw):
            db.commit()
            return True,ALREADY,head
        count,challenges=_proof(proof_raw,context[0],context[1],c["expected_routes_sha256"],
                                c["archive_keys"],c["archive_roster_pin"])
        if (count!=len(context[1]) or len(history)>=MAX_RECORDS
                or (history and count<=history[-1][-1]) or seen&challenges):
            return False,"RETRIEVAL_LEDGER_CAPACITY_OR_REPLAY",None
        seq=len(history)+1
        end=entry_pin(seq,head,expected_proof_sha256)
        db.execute("CREATE TABLE IF NOT EXISTS main."+TABLE+
            " (seq INTEGER PRIMARY KEY,previous TEXT NOT NULL,entry_pin TEXT UNIQUE NOT NULL,"
            "proof_pin TEXT UNIQUE NOT NULL,proof BLOB NOT NULL)")
        for action in ("UPDATE","DELETE"):
            db.execute("CREATE TRIGGER IF NOT EXISTS main.rio_v316_no_"+action.lower()+
                " BEFORE "+action+" ON "+TABLE+" BEGIN SELECT RAISE(ABORT,'append only'); END")
        db.execute("INSERT INTO main."+TABLE+" VALUES(?,?,?,?,?)",
                   (seq,head,end,expected_proof_sha256,proof_raw))
        if _rows(db,context,c)[0]!=history+[(end,expected_proof_sha256,proof_raw,count)]:
            raise ValueError("retrieval readback divergence")
        db.commit()
        return True,RECORDED,end
    except (InvalidTag,OSError,http.client.HTTPException)+ERRORS:
        return False,"INVALID_RETRIEVAL_LEDGER",None
    finally:
        if db.in_transaction:
            db.rollback()


def inspect(*,db,config,expected_count,expected_head,minimum_count,trusted_prefix_head,
            expected_latest_proof_sha256,witness_keys,witness_roster_pin,
            checkpoint_raw,expected_checkpoint_sha256):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_RETRIEVAL_LEDGER_RUNTIME"
    try:
        if type(witness_keys) is not dict:
            raise ValueError("invalid checkpoint witness")
        c=_capture(config)
        wk=dict(witness_keys)
        db.execute("BEGIN")
        context=_context(db,**c)
        federation,publications,ledger,bindings,roles=context
        if (roster(wk)!=witness_roster_pin or set(wk)&set(roles)
                or set(wk.values())&set(roles.values())):
            raise ValueError("checkpoint role reuse")
        _separate_historical(db,ledger,bindings,wk)
        expected=subject(federation_id=federation,count=expected_count,head=expected_head,
            minimum_count=minimum_count,trusted_prefix_head=trusted_prefix_head,
            latest_proof_pin=expected_latest_proof_sha256,publication_head=publications[-1][0],
            routes_pin=c["expected_routes_sha256"],archive_roster_pin=c["archive_roster_pin"],
            witness_keys=wk)
        verify_envelope(_envelope(checkpoint_raw,MAX_CHECKPOINT),expected_checkpoint_sha256,
                        wk,DOMAIN,expected)
        history,_=_rows(db,context,c)
        if (len(history)!=expected_count or history[-1][0]!=expected_head
                or history[minimum_count-1][0]!=trusted_prefix_head
                or history[-1][1]!=expected_latest_proof_sha256
                or history[-1][-1]!=len(publications)):
            return False,"RETRIEVAL_LEDGER_ANCHOR_DIVERGENCE"
        return True,PASS
    except (InvalidTag,OSError,http.client.HTTPException)+ERRORS:
        return False,"INVALID_RETRIEVAL_LEDGER"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args,**kwargs):
    return False
