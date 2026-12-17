"""RIO v32.1 private POSIX database service boundary; informational HOLD.

A fixed private directory, pinned file identities and cooperative flock
serialize service calls. Not a sandbox against the same UID or root.
"""
import os
import sqlite3
import stat
from contextlib import contextmanager
from pathlib import Path

try:
    import fcntl
except ImportError:
    fcntl=None

from cryptography.exceptions import InvalidTag
import visitcard_v320_exclusive_runtime as runtime
import visitcard_v319_runtime_enforcement as prior
from visitcard_v285_consistent_custody_source_replay import _capture_consistent, _thaw
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS

DB="rio.sqlite3"
LOCK="rio.service.lock"
DOMAIN=b"PALACO-RIO-V321-SERVICE-OWNERSHIP\x00"
PASS="VERIFIED_PRIVATE_DATABASE_SERVICE_INFORMATIONAL_HOLD"
MAX_ATTEST=8192


def _check(st,mode,directory=False):
    if (st.st_uid!=os.geteuid() or stat.S_IMODE(st.st_mode)!=mode
            or not (stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode))
            or (not directory and st.st_nlink!=1)):
        raise ValueError("unsafe service filesystem object")
    return [st.st_dev,st.st_ino]


def _identity(root,dfd,lfd):
    if _check(os.lstat(root),0o700,True)!=_check(os.fstat(dfd),0o700,True):
        raise ValueError("service directory replaced")
    db=_check(os.stat(DB,dir_fd=dfd,follow_symlinks=False),0o600)
    lock=_check(os.stat(LOCK,dir_fd=dfd,follow_symlinks=False),0o600)
    if lock!=_check(os.fstat(lfd),0o600) or lock==db:
        raise ValueError("service lock identity")
    for suffix in ("-journal","-wal","-shm"):
        try:
            st=os.stat(DB+suffix,dir_fd=dfd,follow_symlinks=False)
        except FileNotFoundError:
            continue
        if _check(st,0o600) in (db,lock):
            raise ValueError("unsafe sqlite sidecar")
    return dict(uid=os.geteuid(),directory=_check(os.fstat(dfd),0o700,True),
                database=db,lock=lock)


@contextmanager
def _session(directory):
    if fcntl is None or os.name!="posix" or not hasattr(os,"O_NOFOLLOW"):
        raise ValueError("POSIX isolation unavailable")
    if type(directory) is not str or not os.path.isabs(directory):
        raise ValueError("absolute service directory required")
    root=Path(directory)
    if str(root)!=directory or str(root.resolve(strict=True))!=directory:
        raise ValueError("noncanonical service directory")
    dfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        _check(os.fstat(dfd),0o700,True)
        lfd=os.open(LOCK,os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=dfd)
        try:
            _check(os.fstat(lfd),0o600)
            fcntl.flock(lfd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            identity=_identity(root,dfd,lfd)
            # Fixed existing database. No caller-supplied SQL or connection.
            db=sqlite3.connect((root/DB).as_uri()+"?mode=rw",uri=True,
                               isolation_level=None,timeout=2)
            try:
                if _identity(root,dfd,lfd)!=identity:
                    raise ValueError("service identity changed")
                if db.execute("PRAGMA database_list").fetchall()!=[(0,"main",str(root/DB))]:
                    raise ValueError("unexpected sqlite database")
                db.enable_load_extension(False)
                yield db,identity
            finally:
                db.close()
        finally:
            os.close(lfd)
    finally:
        os.close(dfd)


def subject(*,federation_id,activation_pin,migration_pin,schema_sha256,
            identity,service_keys):
    if (not all(_pin(p) for p in (federation_id,activation_pin,migration_pin,schema_sha256))
            or type(identity) is not dict or set(identity)!={"uid","directory","database","lock"}
            or type(identity["uid"]) is not int or identity["uid"]<0
            or any(type(identity[k]) is not list or len(identity[k])!=2
                   or any(type(v) is not int or v<0 for v in identity[k])
                   for k in ("directory","database","lock"))):
        raise ValueError("invalid service attestation")
    return dict(version=1,scope="RIO-V32.1-SERVICE-OWNERSHIP",federation_id=federation_id,
        activation_sha256=activation_pin,migration_sha256=migration_pin,
        schema_sha256=schema_sha256,filesystem_identity=identity,
        service_roster_sha256=roster(service_keys),boundary="PRIVATE_POSIX_COOPERATIVE_LOCK",
        go13="HOLD",authorization="DENY")


def _capture(args):
    if type(args) is not dict or set(args)!={"config","issuer_keys","issuer_roster_pin",
        "cancellation_keys","cancellation_roster_pin","authority_keys","authority_roster_pin",
        "expected_migration_sha256","expected_count","expected_head","writer_keys","writer_roster_pin"}:
        raise ValueError("invalid service request")
    return _thaw(_capture_consistent(args))


def _assess(db,identity,args,activation_pin,service_keys,service_roster_pin):
    db.execute("BEGIN")
    try:
        state=runtime._state(db,**args)
        runtime._activation(db,state,args["expected_migration_sha256"],activation_pin)
        context=state[0]
        prior._role(db,context,service_keys,service_roster_pin)
        if any(set(service_keys)&set(g) or set(service_keys.values())&set(g.values())
               for g in state[-4:]):
            raise ValueError("service role reuse")
        return subject(federation_id=context[0],activation_pin=activation_pin,
            migration_pin=args["expected_migration_sha256"],schema_sha256=runtime.schema_pin(db),
            identity=identity,service_keys=service_keys)
    finally:
        db.rollback()


def prepare(*,directory,args,expected_activation_sha256,service_keys,service_roster_pin):
    private=_capture(args)
    keys=_thaw(_capture_consistent(service_keys))
    with _session(directory) as (db,identity):
        return _assess(db,identity,private,expected_activation_sha256,keys,service_roster_pin)


def _verified(db,identity,args,activation_pin,service_keys,service_roster_pin,
              attestation_raw,expected_attestation_sha256):
    p=_assess(db,identity,args,activation_pin,service_keys,service_roster_pin)
    verify_envelope(_envelope(attestation_raw,MAX_ATTEST),expected_attestation_sha256,
                    service_keys,DOMAIN,p)


def inspect(*,directory,args,expected_activation_sha256,service_keys,service_roster_pin,
            attestation_raw,expected_attestation_sha256):
    try:
        private=_capture(args)
        keys=_thaw(_capture_consistent(service_keys))
        with _session(directory) as (db,identity):
            _verified(db,identity,private,expected_activation_sha256,keys,service_roster_pin,
                      attestation_raw,expected_attestation_sha256)
        return True,PASS
    except (InvalidTag,OSError)+ERRORS:
        return False,"INVALID_PRIVATE_DATABASE_SERVICE"


def record(*,directory,args,expected_activation_sha256,service_keys,service_roster_pin,
           attestation_raw,expected_attestation_sha256,kind,raw,expected_sha256,
           permit_raw,expected_permit_sha256):
    try:
        private=_capture(args)
        keys=_thaw(_capture_consistent(service_keys))
        with _session(directory) as (db,identity):
            _verified(db,identity,private,expected_activation_sha256,keys,service_roster_pin,
                      attestation_raw,expected_attestation_sha256)
            # Runtime repeats full verification under BEGIN IMMEDIATE and
            # atomically commits the permit and event. No connection escapes.
            return runtime.record(db=db,**private,expected_activation_sha256=expected_activation_sha256,
                kind=kind,raw=raw,expected_sha256=expected_sha256,
                permit_raw=permit_raw,expected_permit_sha256=expected_permit_sha256)
    except (InvalidTag,OSError)+ERRORS:
        return False,"INVALID_PRIVATE_DATABASE_SERVICE_WRITE",None


def execution_permitted(*args,**kwargs):
    return False
