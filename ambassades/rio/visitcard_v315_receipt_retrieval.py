"""RIO v31.5 authenticated independent receipt retrieval; HOLD only.

Explicit read-only GET to two caller-pinned public IPv4 endpoints.
No automatic publication, endpoint provisioning or release authority.
"""
import base64
import http.client
import ipaddress
import re
import secrets
import socket
import sqlite3
import ssl

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from visitcard_v314_evidence_publication import _current, _history, MAX_RECORDS
from visitcard_v313_blocker_evidence import _source
from visitcard_v311_governance_audit import _separate_historical
from visitcard_v285_consistent_custody_source_replay import _capture_consistent, _thaw
from visitcard_v173_state_transition import roster
from visitcard_v291_publication_history import _envelope
from visitcard_v288_producer_journal import _hash
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

DOMAIN=b"PALACO-RIO-V315-RECEIPT-READBACK\x00"
ROUTES=b"PALACO-RIO-V315-ROUTES\x00"
PATH="/v1/rio/publication-receipts/"
MAX_RESPONSE=16384
TIMEOUT=5
PASS="VERIFIED_INDEPENDENT_RECEIPT_READBACK_INFORMATIONAL_HOLD"
HOST=re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z",re.ASCII)


def route_pin(routes):
    if type(routes) is not dict or len(routes)!=2:
        raise ValueError("two fixed routes required")
    hosts,ips,pins=set(),set(),set()
    for name,r in routes.items():
        if (type(name) is not str or not 1<=len(name)<=128 or "\x00" in name
                or type(r) is not dict or set(r)!={"host","ipv4","spki_sha256"}):
            raise ValueError("invalid route")
        h,ip,pin=r["host"],r["ipv4"],r["spki_sha256"]
        if (type(h) is not str or len(h)>253 or not HOST.fullmatch(h)
                or not h.rsplit(".",1)[-1][0].isalpha()
                or h.endswith((".localhost",".local",".internal",".test",".invalid",".example"))
                or type(ip) is not str or not _pin(pin)):
            raise ValueError("invalid route authority")
        addr=ipaddress.IPv4Address(ip)
        if str(addr)!=ip or not addr.is_global or addr.is_multicast or addr.is_reserved:
            raise ValueError("nonpublic route")
        if h in hosts or ip in ips or pin in pins:
            raise ValueError("route reuse")
        hosts.add(h)
        ips.add(ip)
        pins.add(pin)
    return _hash(ROUTES+_canonical(routes))


def subject(*,name,challenge,federation_id,head,bundle_pin,receipt_pin,routes_pin):
    if (type(name) is not str or not 1<=len(name)<=128 or "\x00" in name
            or not all(_pin(p) for p in (challenge,federation_id,head,bundle_pin,receipt_pin,routes_pin))):
        raise ValueError("invalid retrieval subject")
    return dict(version=1,scope="RIO-V31.5-RECEIPT-READBACK",archive_id=name,
        challenge=challenge,federation_id=federation_id,publication_head_sha256=head,
        bundle_sha256=bundle_pin,receipt_sha256=receipt_pin,routes_sha256=routes_pin,
        disposition="READBACK_ONLY",go13="HOLD",authorization="DENY")


def _spki(cert):
    return _hash(x509.load_der_x509_certificate(cert).public_key().public_bytes(
        Encoding.DER,PublicFormat.SubjectPublicKeyInfo))


def _read_response(response):
    if response.status!=200:
        raise ValueError("unexpected HTTP status")
    headers={}
    for name,value in response.getheaders():
        name=name.lower()
        if name in headers and name in ("content-type","content-length","transfer-encoding","content-encoding"):
            raise ValueError("duplicate framing header")
        headers[name]=value
    if (headers.get("content-type","").strip().lower()!="application/json"
            or "transfer-encoding" in headers or headers.get("content-encoding","identity")!="identity"):
        raise ValueError("invalid response framing")
    size=headers.get("content-length","")
    if (not size.isascii() or not size.isdecimal() or len(size)>5
            or not 1<=int(size)<=MAX_RESPONSE):
        raise ValueError("invalid declared length")
    raw=response.read(int(size))
    if type(raw) is not bytes or len(raw)!=int(size):
        raise ValueError("truncated response")
    return raw


def _fetch(route,receipt_pin,challenge):
    # Numeric IPv4 avoids a second hostname resolution and DNS rebinding.
    # Hostname certificate validation and SPKI pinning precede HTTP traffic.
    ctx=ssl.create_default_context()
    ctx.minimum_version=ssl.TLSVersion.TLSv1_2
    conn=http.client.HTTPSConnection(route["host"],443,timeout=TIMEOUT,context=ctx)
    sock=socket.create_connection((route["ipv4"],443),timeout=TIMEOUT)
    try:
        conn.sock=ctx.wrap_socket(sock,server_hostname=route["host"])
        if _spki(conn.sock.getpeercert(binary_form=True))!=route["spki_sha256"]:
            raise ValueError("TLS SPKI divergence")
        conn.request("GET",PATH+receipt_pin,headers={
            "Accept":"application/json","Accept-Encoding":"identity",
            "X-Rio-Challenge":challenge,"Connection":"close",
            "Cache-Control":"no-store","User-Agent":"PALACO-RIO-v31.5"})
        with conn.getresponse() as response:
            return _read_response(response)
    finally:
        conn.close()
        sock.close()


def _verify_response(raw,expected,key,receipt):
    obj=_envelope(raw,MAX_RESPONSE)
    if (set(obj)!={"payload","signature","receipt"} or
            _canonical(obj["payload"])!=_canonical(expected) or
            _canonical(obj["receipt"])!=receipt):
        raise ValueError("readback scope or receipt divergence")
    sig=obj["signature"]
    if type(sig) is not str or len(sig)!=86 or not sig.isascii():
        raise ValueError("invalid readback signature")
    decoded=base64.b64decode(sig+"==",altchars=b"-_",validate=True)
    if len(decoded)!=64 or base64.urlsafe_b64encode(decoded).rstrip(b"=").decode()!=sig:
        raise ValueError("noncanonical signature")
    Ed25519PublicKey.from_public_bytes(key).verify(decoded,DOMAIN+
        expected["archive_id"].encode()+b"\x00"+_canonical(expected))


def _snapshot(db,*,publication,routes,expected_routes_sha256,archive_keys,archive_roster_pin):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        raise ValueError("invalid retrieval runtime")
    db.execute("BEGIN")
    try:
        p=publication
        n,m=p["expected_count"],p["minimum_count"]
        if (type(n) is not int or type(m) is not int or not 1<=m<=n<=MAX_RECORDS
                or not all(_pin(v) for v in (p["expected_head"],p["trusted_prefix_head"],
                                             p["expected_latest_receipt_sha256"]))):
            raise ValueError("invalid publication anchors")
        c,pk,raw=_current(db,p["config"],p["publisher_keys"],p["publisher_roster_pin"])
        history=_history(db,c,pk)
        if (len(history)!=n or history[-1][0]!=p["expected_head"]
                or history[m-1][0]!=p["trusted_prefix_head"]
                or history[-1][2]!=p["expected_latest_receipt_sha256"] or history[-1][3]!=raw):
            raise ValueError("publication history divergence")
        if (route_pin(routes)!=expected_routes_sha256 or roster(archive_keys)!=archive_roster_pin
                or set(routes)!=set(archive_keys)):
            raise ValueError("archive anchors")
        source,report,bindings,roles=_source(db,c["source"])
        for group in (roles,pk,c["attestor_keys"],c["checkpoint_keys"]):
            if set(archive_keys)&set(group) or set(archive_keys.values())&set(group.values()):
                raise ValueError("archive role reuse")
        _separate_historical(db,source["ledger"],bindings,archive_keys)
        end,bpin,rpin,_,receipt,_=history[-1]
        return report["federation_id"],end,bpin,rpin,receipt
    finally:
        db.rollback()


def inspect(*,db,publication,routes,expected_routes_sha256,archive_keys,archive_roster_pin):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_RECEIPT_RETRIEVAL_RUNTIME"
    try:
        config=_thaw(_capture_consistent(dict(publication=publication,routes=routes,
            expected_routes_sha256=expected_routes_sha256,archive_keys=archive_keys,
            archive_roster_pin=archive_roster_pin)))
        before=_snapshot(db,**config)
        federation,head,bpin,rpin,receipt=before
        challenges=set()
        for name in sorted(config["routes"]):
            challenge=secrets.token_hex(32)
            if challenge in challenges:
                raise ValueError("challenge reuse")
            challenges.add(challenge)
            expected=subject(name=name,challenge=challenge,federation_id=federation,head=head,
                bundle_pin=bpin,receipt_pin=rpin,routes_pin=expected_routes_sha256)
            raw=_fetch(config["routes"][name],rpin,challenge)
            _verify_response(raw,expected,config["archive_keys"][name],receipt)
        # No DB transaction spans network I/O. Recheck exact local history.
        if _snapshot(db,**config)!=before:
            raise ValueError("local state changed during retrieval")
        return True,PASS
    except (InvalidTag,OSError,http.client.HTTPException)+ERRORS:
        return False,"INVALID_INDEPENDENT_RECEIPT_RETRIEVAL"


def execution_permitted(*args,**kwargs):
    return False
