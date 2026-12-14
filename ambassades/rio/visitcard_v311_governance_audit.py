"""RIO v31.1 unified constitutional readiness review; informational HOLD.

A signed audit describes the verified historical scope and unresolved
release prerequisites. It is not a release authorization or time oracle.
No secret persistence, database changes or external calls.
"""
import sqlite3

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from visitcard_v310_authority_succession import (
    verify_in_transaction as verify_authority, PASS as AUTHORITY_PASS,
)
from visitcard_v305_encrypted_archive_ledger import replay
from visitcard_v306_key_rotation import REPLAY_FIELDS, _frame
from visitcard_v304_encrypted_custody import _stored
from visitcard_v303_historical_archive import _unpack, _restore, _archive_separation
from visitcard_v285_consistent_custody_source_replay import _capture_consistent, _thaw
from visitcard_v272_checkpoint_witness_succession import decoded
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_v256_snapshot_admission import _pin

DOMAIN=b"PALACO-RIO-V311-INDEPENDENT-GOVERNANCE-AUDIT\x00"
PASS="VERIFIED_CONSTITUTIONAL_READINESS_INFORMATIONAL_HOLD"
BLOCKERS=(
    "EXTERNAL_ANCHOR_CUSTODY_NOT_ESTABLISHED_BY_THIS_AUDIT",
    "GOVERNANCE_OPERATOR_INDEPENDENCE_NOT_ESTABLISHED",
    "PRODUCTION_KEY_MANAGEMENT_NOT_ESTABLISHED",
    "TRUSTED_TIME_AND_FRESHNESS_NOT_ESTABLISHED",
    "LEGACY_WRITER_ENFORCEMENT_NOT_ESTABLISHED",
    "FEDERATION_SCALE_AND_RECOVERY_NOT_CERTIFIED",
    "EXPLICIT_RELEASE_AUTHORIZATION_ABSENT",
)


def _roles(config, reviewer_keys):
    ledger=config["ledger"]
    groups=[reviewer_keys,ledger["archive_keys"],ledger["custody_keys"]]
    groups.extend(config[f] for f in ("recovery_keys","witness_keys","authority_keys","governance_keys"))
    for field in ("rotations","authority_history"):
        for raw in config[field]:
            groups.append(decoded(_envelope(raw,16384)["incoming"]["payload"]["new_roster"]))
    names,public=set(),set()
    combined={}
    for group in groups:
        roster(group)
        if names&set(group) or public&set(group.values()):
            raise ValueError("readiness witness reuse")
        names.update(group)
        public.update(group.values())
        combined.update(group)
    return combined


def _separate_historical(db, ledger, bindings, roles):
    # The complete v31.0 verification must already have authenticated
    # every original package, including framing and signed snapshot pins.
    # Check all audit-layer roles against all original historical tenants,
    # even a roster that has not yet signed a particular rotation.
    for incident,binding in sorted(bindings.items()):
        raw=_stored(db,incident)[1]
        key=ledger["decryption_keys"][binding["key_sha256"]]
        end,nonce=_frame(raw)
        plaintext=AESGCM(key).decrypt(nonce,raw[end+12:],raw[:end])
        size=int.from_bytes(plaintext[:4],"big")
        config,rows=_unpack(plaintext[4:4+size],binding["snapshot_sha256"])
        historical=sqlite3.connect(":memory:",isolation_level=None)
        try:
            historical.execute("BEGIN")
            _restore(historical,rows)
            _archive_separation(historical,config,roles)
        finally:
            historical.close()


def _assess(db, config, reviewer_keys, reviewer_roster_pin):
    if (type(db) is not sqlite3.Connection or not db.in_transaction
            or type(config) is not dict or "db" in config
            or type(reviewer_keys) is not dict or not _pin(reviewer_roster_pin)):
        raise ValueError("invalid readiness runtime")
    # Private bounded reconstruction; caller must keep data stable while
    # capturing. Two matching captures do not prove an atomic producer.
    captured=_thaw(_capture_consistent(dict(config=config,reviewer_keys=reviewer_keys)))
    c,keys=captured["config"],captured["reviewer_keys"]
    if roster(keys)!=reviewer_roster_pin:
        raise ValueError("reviewer pin divergence")
    result=verify_authority(db=db,**c)
    if type(result) is not tuple or result!=(True,AUTHORITY_PASS) or result[0] is not True:
        raise ValueError("constitutional evidence refused")
    ledger=c["ledger"]
    bindings,active=replay(**{k:ledger[k] for k in REPLAY_FIELDS})
    roles=_roles(c,keys)
    _separate_historical(db,ledger,bindings,roles)
    blockers=BLOCKERS+(() if bindings else ("NO_HISTORICAL_ARCHIVE_EVIDENCE",))
    return dict(version=1,scope="RIO-V31.1-INDEPENDENT-GOVERNANCE-AUDIT",
        federation_id=ledger["federation_id"],reviewer_roster_sha256=reviewer_roster_pin,
        governance_roster_sha256=c["governance_roster_pin"],
        witness_roster_sha256=c["witness_roster_pin"],
        authority_genesis_roster_sha256=c["authority_roster_pin"],
        recovery_genesis_roster_sha256=c["recovery_roster_pin"],
        custody_roster_sha256=ledger["custody_roster_pin"],
        archive_roster_sha256=ledger["archive_roster_pin"],
        lifecycle_count=ledger["expected_count"],lifecycle_head_sha256=ledger["expected_head"],
        lifecycle_checkpoint_sha256=ledger["expected_checkpoint_sha256"],
        lifecycle_minimum_count=ledger["minimum_count"],
        lifecycle_prefix_sha256=ledger["trusted_prefix_head"],
        archive_count=len(bindings),archive_set_sha256=ledger["expected_set_sha256"],
        active_key_sha256=active,rotation_count=len(c["entries"]),
        rotation_set_sha256=c["expected_set_sha256"],
        previous_rotation_count=len(c["previous_entries"]),
        previous_rotation_set_sha256=c["expected_previous_set_sha256"],
        rotation_checkpoint_sha256=c["expected_checkpoint_sha256"],
        recovery_count=len(c["rotations"]),recovery_sha256=c["expected_succession_sha256"],
        recovery_minimum_count=c["minimum_succession_count"],
        recovery_prefix_sha256=c["trusted_succession_prefix_sha256"],
        current_recovery_roster_sha256=c["expected_current_recovery_roster_sha256"],
        authority_count=len(c["authority_history"]),authority_sha256=c["expected_authority_sha256"],
        authority_minimum_count=c["minimum_authority_count"],
        authority_prefix_sha256=c["trusted_authority_prefix_sha256"],
        current_authority_roster_sha256=c["expected_current_authority_roster_sha256"],
        historical_role_separation="VERIFIED_WITHIN_CAPTURED_EVIDENCE",
        cryptographic_status="VERIFIED_HISTORICAL_ONLY",
        blockers=list(blockers),production_ready=False,go13="HOLD",authorization="DENY")


def prepare(*,db,config,reviewer_keys,reviewer_roster_pin):
    """Derive exact unsigned report from verified evidence; no writes."""
    if type(db) is not sqlite3.Connection or db.in_transaction:
        raise ValueError("invalid readiness runtime")
    try:
        db.execute("BEGIN")
        return _assess(db,config,reviewer_keys,reviewer_roster_pin)
    finally:
        if db.in_transaction:
            db.rollback()


def verify_in_transaction(*,db,config,reviewer_keys,reviewer_roster_pin,
                          audit_raw,expected_audit_sha256):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"INVALID_CONSTITUTIONAL_READINESS_RUNTIME"
        if not _pin(expected_audit_sha256):
            raise ValueError("invalid audit pin")
        # Freeze the complete input once for both assessment and signature.
        private=_thaw(_capture_consistent(dict(config=config,reviewer_keys=reviewer_keys)))
        expected=_assess(db,private["config"],private["reviewer_keys"],reviewer_roster_pin)
        verify_envelope(_envelope(audit_raw,8192),expected_audit_sha256,
                        private["reviewer_keys"],DOMAIN,expected)
        return True,PASS
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_CONSTITUTIONAL_READINESS_AUDIT"


def inspect(*,db,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_CONSTITUTIONAL_READINESS_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db,**config)
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_CONSTITUTIONAL_READINESS_AUDIT"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args,**kwargs):
    return False
