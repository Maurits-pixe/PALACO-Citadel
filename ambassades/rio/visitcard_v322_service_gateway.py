"""RIO v32.2 one-request authenticated Linux Unix-socket gateway.

Trusted server supplies database config and independent trust pins.
No listener, daemon, account provisioning, or operational release.
"""
import os
import secrets
import socket
import struct
import time

from cryptography.exceptions import InvalidTag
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

DOMAIN=b"PALACO-RIO-V322-GATEWAY-POLICY\x00"
REQUEST=b"PALACO-RIO-V322-GATEWAY-REQUEST\x00"
MAX_FRAME=114688
MAX_POLICY=8192
IO_SECONDS=10
PASS="VERIFIED_AUTHENTICATED_GATEWAY_INFORMATIONAL_HOLD"


def policy_subject(*,service_pin,activation_pin,head,count,publication_head,
                   peer_uid,peer_gid,service_uid,client_keys,gateway_keys):
    if (not all(_pin(p) for p in (service_pin,activation_pin,head,publication_head))
            or type(count) is not int or not 0<=count<=prior.MAX_EVENTS
            or (count==0)!=(head==prior.ZERO)
            or any(type(v) is not int or not 0<=v<=0xffffffff
                   for v in (peer_uid,peer_gid,service_uid))):
        raise ValueError("invalid gateway policy")
    return dict(version=1,scope="RIO-V32.2-GATEWAY-POLICY",
        service_sha256=service_pin,activation_sha256=activation_pin,
        head_sha256=head,count=count,publication_head_sha256=publication_head,
        peer_uid=peer_uid,peer_gid=peer_gid,service_uid=service_uid,
        client_roster_sha256=roster(client_keys),gateway_roster_sha256=roster(gateway_keys),
        operations=["INSPECT","APPEND"],go13="HOLD",authorization="DENY")


def request_subject(*,policy_pin,challenge,operation,event=None):
    if not _pin(policy_pin) or not _pin(challenge):
        raise ValueError("invalid gateway request anchors")
    if operation=="INSPECT" and event is None:
        pass
    elif operation=="APPEND":
        if (type(event) is not dict or set(event)!={"kind","raw","permit"}
                or event["kind"] not in ("ISSUE","CONSUME","CANCEL")):
            raise ValueError("invalid append shape")
        for field,limit in (("raw",prior.MAX_BUNDLE),("permit",runtime.MAX_PERMIT)):
            v=event[field]
            if type(v) is not str or not 2<=len(v)<=2*limit or len(v)%2:
                raise ValueError("invalid append bytes")
            if bytes.fromhex(v).hex()!=v:
                raise ValueError("noncanonical append bytes")
    else:
        raise ValueError("unknown gateway operation")
    return dict(version=1,scope="RIO-V32.2-GATEWAY-REQUEST",policy_sha256=policy_pin,
        challenge=challenge,operation=operation,event=event,go13="HOLD",authorization="DENY")


def _peer(conn):
    if (type(conn) is not socket.socket or conn.family!=socket.AF_UNIX
            or conn.type!=socket.SOCK_STREAM or not hasattr(socket,"SO_PEERCRED")):
        raise ValueError("Linux Unix stream required")
    pid,uid,gid=struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
    if pid<=0 or uid<0 or gid<0:
        raise ValueError("invalid peer credentials")
    return uid,gid


def _remaining(deadline):
    remaining=deadline-time.monotonic()
    if remaining<=0:
        raise TimeoutError("gateway IO deadline")
    return remaining


def _exact(conn,n,deadline):
    result=bytearray()
    while len(result)<n:
        conn.settimeout(_remaining(deadline))
        part=conn.recv(n-len(result))
        if not part:
            raise ValueError("truncated gateway frame")
        result.extend(part)
    return bytes(result)


def _read(conn,deadline):
    n=int.from_bytes(_exact(conn,4,deadline),"big")
    if not 1<=n<=MAX_FRAME:
        raise ValueError("gateway frame capacity")
    return _exact(conn,n,deadline)


def _send(conn,raw,deadline):
    if type(raw) is not bytes or not 1<=len(raw)<=MAX_FRAME:
        raise ValueError("gateway frame capacity")
    conn.settimeout(_remaining(deadline))
    conn.sendall(len(raw).to_bytes(4,"big")+raw)


def _independent(db,identity,private,service_keys,service_roster_pin,activation_pin,
                 attestation_raw,attestation_pin,client_keys,gateway_keys):
    service._verified(db,identity,private,activation_pin,service_keys,service_roster_pin,
                      attestation_raw,attestation_pin)
    db.execute("BEGIN")
    try:
        state=runtime._state(db,**private)
        runtime._activation(db,state,private["expected_migration_sha256"],activation_pin)
        context=state[0]
        groups=list(state[-4:])+[service_keys]
        for keys in (client_keys,gateway_keys):
            prior._role(db,context,keys,roster(keys))
            if any(set(keys)&set(g) or set(keys.values())&set(g.values()) for g in groups):
                raise ValueError("gateway role reuse")
            groups.append(keys)
    finally:
        db.rollback()


def serve_one(*,conn,directory,args,expected_activation_sha256,service_keys,service_roster_pin,
              attestation_raw,expected_attestation_sha256,client_keys,gateway_keys,
              client_roster_pin,gateway_roster_pin,peer_uid,peer_gid,
              policy_raw,expected_policy_sha256):
    """Own and close one connected socket. Return only a bounded status.

    All parameters except the framed request are trusted service settings.
    No untrusted request can supply a database path, keys, or SQL.
    """
    try:
        if _peer(conn)!=(peer_uid,peer_gid):
            raise ValueError("peer credentials refused")
        private=service._capture(args)
        captured=_thaw(_capture_consistent(dict(service=service_keys,client=client_keys,
                                                gateway=gateway_keys)))
        sk,ck,gk=(captured[k] for k in ("service","client","gateway"))
        if roster(ck)!=client_roster_pin or roster(gk)!=gateway_roster_pin:
            raise ValueError("gateway roster pin")
        policy=policy_subject(service_pin=expected_attestation_sha256,
            activation_pin=expected_activation_sha256,head=private["expected_head"],
            count=private["expected_count"],
            publication_head=private["config"]["publication"]["expected_head"],
            peer_uid=peer_uid,peer_gid=peer_gid,service_uid=os.geteuid(),
            client_keys=ck,gateway_keys=gk)
        verify_envelope(_envelope(policy_raw,MAX_POLICY),expected_policy_sha256,gk,DOMAIN,policy)
        challenge=secrets.token_hex(32)
        deadline=time.monotonic()+IO_SECONDS
        _send(conn,_canonical(dict(challenge=challenge,policy_sha256=expected_policy_sha256)),deadline)
        raw=_read(conn,deadline)
        env=_envelope(raw,MAX_FRAME)
        p=env["payload"]
        expected=request_subject(policy_pin=expected_policy_sha256,challenge=challenge,
                                 operation=p["operation"],event=p["event"])
        verify_envelope(env,_hash(raw),ck,REQUEST,expected)
        if _peer(conn)!=(peer_uid,peer_gid):
            raise ValueError("peer credentials changed")
        with service._session(directory) as (db,identity):
            _independent(db,identity,private,sk,service_roster_pin,expected_activation_sha256,
                attestation_raw,expected_attestation_sha256,ck,gk)
            if expected["operation"]=="INSPECT":
                result=(True,PASS,None)
            else:
                e=expected["event"]
                event,permit=bytes.fromhex(e["raw"]),bytes.fromhex(e["permit"])
                result=runtime.record(db=db,**private,expected_activation_sha256=expected_activation_sha256,
                    kind=e["kind"],raw=event,expected_sha256=_hash(event),
                    permit_raw=permit,expected_permit_sha256=_hash(permit))
                if (type(result) is not tuple or len(result)!=3 or result[0] is not True
                        or result[1] not in (prior.ISSUED,prior.CONSUMED,prior.CANCELLED)
                        or not _pin(result[2])):
                    result=(False,"GATEWAY_APPEND_REFUSED",None)
        # Response failure after commit is indeterminate to the client; never
        # retry automatically. Read-only reconciliation is required.
        _send(conn,_canonical(result),time.monotonic()+IO_SECONDS)
        return result
    except (InvalidTag,OSError)+ERRORS:
        return False,"GATEWAY_REQUEST_REFUSED",None
    finally:
        if type(conn) is socket.socket:
            conn.close()


def execution_permitted(*args,**kwargs):
    return False
