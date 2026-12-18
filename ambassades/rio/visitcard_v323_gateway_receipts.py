"""RIO v32.3 atomic append/session receipt; HOLD only.

Trusted service-side signer returns canonical dual-signature receipt.
No private key, SQL, config or signing callback accepted over IPC.
"""
import os
import secrets
import time
import socket

from cryptography.exceptions import InvalidTag
import visitcard_v322_service_gateway as gateway
import visitcard_v321_private_service as service
import visitcard_v320_exclusive_runtime as runtime
import visitcard_v319_runtime_enforcement as prior
from visitcard_v285_consistent_custody_source_replay import _capture_consistent, _thaw
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v288_producer_journal import _hash
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

DOMAIN=b"PALACO-RIO-V323-RECEIPT-POLICY\x00"
REQUEST=b"PALACO-RIO-V323-APPEND-REQUEST\x00"
RECEIPT=b"PALACO-RIO-V323-COMMITTED-RECEIPT\x00"
TABLE="rio_v323_gateway_sessions"
MAX_RECEIPT=8192
COMMITTED="GATEWAY_RECEIPT_COMMITTED_HOLD"
INDETERMINATE="GATEWAY_DELIVERY_INDETERMINATE_HOLD"
REFUSED="GATEWAY_SESSION_REFUSED"
DDL="CREATE TABLE "+TABLE+" (request_pin TEXT PRIMARY KEY NOT NULL,challenge TEXT UNIQUE NOT NULL,seq INTEGER UNIQUE NOT NULL,policy BLOB NOT NULL,request BLOB NOT NULL,receipt BLOB NOT NULL)"
GUARDS=(
    "CREATE TRIGGER "+TABLE+"_no_update BEFORE UPDATE ON "+TABLE+" BEGIN SELECT RAISE(ABORT,'immutable session'); END",
    "CREATE TRIGGER "+TABLE+"_no_delete BEFORE DELETE ON "+TABLE+" BEGIN SELECT RAISE(ABORT,'immutable session'); END",
    "CREATE TRIGGER "+TABLE+"_no_replace BEFORE INSERT ON "+TABLE+
    " WHEN EXISTS(SELECT 1 FROM "+TABLE+" WHERE request_pin=NEW.request_pin OR challenge=NEW.challenge OR seq=NEW.seq) BEGIN SELECT RAISE(ABORT,'session already consumed'); END"
)


def policy_subject(*,receipt_keys,**kwargs):
    p=gateway.policy_subject(**kwargs)
    p.update(scope="RIO-V32.3-RECEIPT-POLICY",operations=["APPEND"],
             receipt_roster_sha256=roster(receipt_keys))
    return p


def request_subject(*,policy_pin,challenge,event):
    p=gateway.request_subject(policy_pin=policy_pin,challenge=challenge,
                              operation="APPEND",event=event)
    p["scope"]="RIO-V32.3-APPEND-REQUEST"
    return p


def receipt_subject(*,policy_pin,request_pin,challenge,sequence,previous,kind,
                    event_pin,permit_pin,entry_pin,receipt_keys):
    if (not all(_pin(p) for p in (policy_pin,request_pin,challenge,permit_pin,entry_pin))
            or prior.entry_pin(sequence,previous,kind,event_pin)!=entry_pin):
        raise ValueError("invalid receipt binding")
    return dict(version=1,scope="RIO-V32.3-COMMITTED-RECEIPT",
        policy_sha256=policy_pin,request_sha256=request_pin,challenge=challenge,
        sequence=sequence,previous_sha256=previous,kind=kind,event_sha256=event_pin,
        permit_sha256=permit_pin,entry_sha256=entry_pin,
        receipt_roster_sha256=roster(receipt_keys),disposition="LEDGER_APPEND_ONLY",
        go13="HOLD",authorization="DENY")


def _schema(db,create=False):
    found=db.execute("SELECT type,sql FROM main.sqlite_master WHERE name=?",(TABLE,)).fetchall()
    if not found and create:
        db.execute(DDL)
        for sql in GUARDS:
            db.execute(sql)
        found=db.execute("SELECT type,sql FROM main.sqlite_master WHERE name=?",(TABLE,)).fetchall()
    if found!=[("table",DDL)]:
        raise ValueError("session schema divergence")
    triggers=db.execute("SELECT sql FROM main.sqlite_master WHERE type='trigger' AND tbl_name=?",(TABLE,)).fetchall()
    if sorted(x[0] for x in triggers)!=sorted(GUARDS):
        raise ValueError("session trigger divergence")


def _groups(service_keys,client_keys,gateway_keys,receipt_keys,
            service_roster_pin,client_roster_pin,gateway_roster_pin,receipt_roster_pin):
    groups=_thaw(_capture_consistent(dict(s=service_keys,c=client_keys,g=gateway_keys,r=receipt_keys)))
    result=tuple(groups[k] for k in ("s","c","g","r"))
    if tuple(map(roster,result))!=(service_roster_pin,client_roster_pin,gateway_roster_pin,receipt_roster_pin):
        raise ValueError("receipt gateway role pin")
    return result


def _receipt_role(db,state,sk,ck,gk,rk):
    prior._role(db,state[0],rk,roster(rk))
    if any(set(rk)&set(g) or set(rk.values())&set(g.values()) for g in (*state[-4:],sk,ck,gk)):
        raise ValueError("receipt role reuse")


def _policy(private,activation_pin,service_pin,peer_uid,peer_gid,ck,gk,rk,**overrides):
    args=dict(service_pin=service_pin,activation_pin=activation_pin,
        head=private["expected_head"],count=private["expected_count"],
        publication_head=private["config"]["publication"]["expected_head"],
        peer_uid=peer_uid,peer_gid=peer_gid,service_uid=os.geteuid(),
        client_keys=ck,gateway_keys=gk,receipt_keys=rk)
    args.update(overrides)
    return policy_subject(**args)


def _row(db,request_pin):
    return db.execute("SELECT request_pin,challenge,seq,"
        "CASE WHEN length(policy)<=? THEN policy END,"
        "CASE WHEN length(request)<=? THEN request END,"
        "CASE WHEN length(receipt)<=? THEN receipt END FROM main."+TABLE+
        " WHERE request_pin=? LIMIT 2",(gateway.MAX_POLICY,gateway.MAX_FRAME,
        MAX_RECEIPT,request_pin)).fetchall()


def serve_one(*,conn,directory,args,expected_activation_sha256,service_keys,service_roster_pin,
              attestation_raw,expected_attestation_sha256,client_keys,gateway_keys,
              client_roster_pin,gateway_roster_pin,receipt_keys,receipt_roster_pin,
              peer_uid,peer_gid,policy_raw,expected_policy_sha256,receipt_signer):
    """Single APPEND. Signing/registration precedes commit; delivery follows it."""
    attempted=False
    try:
        private=service._capture(args)
        sk,ck,gk,rk=_groups(service_keys,client_keys,gateway_keys,receipt_keys,
            service_roster_pin,client_roster_pin,gateway_roster_pin,receipt_roster_pin)
        if gateway._peer(conn)!=(peer_uid,peer_gid):
            raise ValueError("peer credentials")
        p=_policy(private,expected_activation_sha256,expected_attestation_sha256,
                  peer_uid,peer_gid,ck,gk,rk)
        verify_envelope(_envelope(policy_raw,gateway.MAX_POLICY),expected_policy_sha256,gk,DOMAIN,p)
        challenge=secrets.token_hex(32)
        deadline=time.monotonic()+gateway.IO_SECONDS
        gateway._send(conn,_canonical(dict(challenge=challenge,policy_sha256=expected_policy_sha256)),deadline)
        request=gateway._read(conn,deadline)
        env=_envelope(request,gateway.MAX_FRAME)
        expected=request_subject(policy_pin=expected_policy_sha256,challenge=challenge,
                                 event=env["payload"]["event"])
        request_pin=_hash(request)
        verify_envelope(env,request_pin,ck,REQUEST,expected)
        e=expected["event"]
        raw,permit=bytes.fromhex(e["raw"]),bytes.fromhex(e["permit"])
        seq=private["expected_count"]+1
        if gateway._peer(conn)!=(peer_uid,peer_gid):
            raise ValueError("peer credentials changed")
        receipt=[]
        with service._session(directory) as (db,identity):
            gateway._independent(db,identity,private,sk,service_roster_pin,
                expected_activation_sha256,attestation_raw,expected_attestation_sha256,ck,gk)
            def persist(after,end):
                _receipt_role(db,after,sk,ck,gk,rk)
                _schema(db,create=True)
                payload=receipt_subject(policy_pin=expected_policy_sha256,request_pin=request_pin,
                    challenge=challenge,sequence=seq,previous=private["expected_head"],kind=e["kind"],
                    event_pin=_hash(raw),permit_pin=_hash(permit),entry_pin=end,receipt_keys=rk)
                signed=receipt_signer(dict(payload))
                verify_envelope(_envelope(signed,MAX_RECEIPT),_hash(signed),rk,RECEIPT,payload)
                row=(request_pin,challenge,seq,policy_raw,request,signed)
                db.execute("INSERT INTO main."+TABLE+" VALUES(?,?,?,?,?,?)",row)
                if _row(db,request_pin)!=[row]:
                    raise ValueError("session readback divergence")
                receipt.append(signed)
            attempted=True
            result=runtime._record(db=db,**private,expected_activation_sha256=expected_activation_sha256,
                kind=e["kind"],raw=raw,expected_sha256=_hash(raw),permit_raw=permit,
                expected_permit_sha256=_hash(permit),before_commit=persist)
            if result[0] is not True:
                return False,INDETERMINATE,None
        gateway._send(conn,receipt[0],time.monotonic()+gateway.IO_SECONDS)
        return True,COMMITTED,receipt[0]
    except (InvalidTag,OSError)+ERRORS:
        return False,INDETERMINATE if attempted else REFUSED,None
    finally:
        if type(conn) is socket.socket:
            conn.close()


def recover(*,directory,args,expected_activation_sha256,service_keys,service_roster_pin,
            attestation_raw,expected_attestation_sha256,client_keys,gateway_keys,
            client_roster_pin,gateway_roster_pin,receipt_keys,receipt_roster_pin,
            peer_uid,peer_gid,expected_policy_sha256,expected_request_sha256):
    """Reconcile a committed request under independently supplied current anchors."""
    try:
        if not all(_pin(p) for p in (expected_policy_sha256,expected_request_sha256)):
            raise ValueError("recovery anchors")
        private=service._capture(args)
        sk,ck,gk,rk=_groups(service_keys,client_keys,gateway_keys,receipt_keys,
            service_roster_pin,client_roster_pin,gateway_roster_pin,receipt_roster_pin)
        with service._session(directory) as (db,identity):
            gateway._independent(db,identity,private,sk,service_roster_pin,
                expected_activation_sha256,attestation_raw,expected_attestation_sha256,ck,gk)
            db.execute("BEGIN")
            try:
                state=runtime._state(db,**private)
                base=runtime._activation(db,state,private["expected_migration_sha256"],expected_activation_sha256)
                _receipt_role(db,state,sk,ck,gk,rk)
                _schema(db)
                rows=_row(db,expected_request_sha256)
                if len(rows)!=1:
                    raise ValueError("unknown session")
                req,challenge,seq,policy_raw,request,receipt=rows[0]
                history=state[1]
                if type(seq) is not int or not base<seq<=len(history):
                    raise ValueError("receipt sequence")
                end,kind,event_pin,raw=history[seq-1]
                previous=history[seq-2][0] if seq>1 else prior.ZERO
                permit_rows=db.execute("SELECT pin,CASE WHEN length(raw)<=? THEN raw END FROM main."+
                    runtime.PERMITS+" WHERE seq=?",(runtime.MAX_PERMIT,seq)).fetchall()
                if len(permit_rows)!=1:
                    raise ValueError("missing permit")
                permit_pin,permit=permit_rows[0]
                publication=_envelope(permit,runtime.MAX_PERMIT)["payload"]["publication_head_sha256"]
                p=_policy(private,expected_activation_sha256,expected_attestation_sha256,
                    peer_uid,peer_gid,ck,gk,rk,head=previous,count=seq-1,publication_head=publication)
                verify_envelope(_envelope(policy_raw,gateway.MAX_POLICY),expected_policy_sha256,gk,DOMAIN,p)
                expected=request_subject(policy_pin=expected_policy_sha256,challenge=challenge,
                    event=dict(kind=kind,raw=raw.hex(),permit=permit.hex()))
                verify_envelope(_envelope(request,gateway.MAX_FRAME),req,ck,REQUEST,expected)
                payload=receipt_subject(policy_pin=expected_policy_sha256,request_pin=req,
                    challenge=challenge,sequence=seq,previous=previous,kind=kind,event_pin=event_pin,
                    permit_pin=permit_pin,entry_pin=end,receipt_keys=rk)
                verify_envelope(_envelope(receipt,MAX_RECEIPT),_hash(receipt),rk,RECEIPT,payload)
                return True,COMMITTED,receipt
            finally:
                db.rollback()
    except (InvalidTag,OSError)+ERRORS:
        return False,INDETERMINATE,None


def execution_permitted(*args,**kwargs):
    return False
