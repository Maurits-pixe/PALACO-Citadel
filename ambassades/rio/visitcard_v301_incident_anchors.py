"""RIO v30.1 externally anchored incident-set continuity. HOLD only.

A fixed independent witness pair signs the entire incident set. Every
stored observation is reverified, not merely its content digest.
"""
import sqlite3

from visitcard_v300_federation_integrity import (
    TABLE, MAX_INCIDENTS, MAX_INCIDENT_BYTES, INCIDENT_DOMAIN, incident,
)
from visitcard_v288_producer_journal import _hash
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

DOMAIN = b"PALACO-RIO-V301-INCIDENT-SET-CHECKPOINT\x00"
SET_DOMAIN = b"PALACO-RIO-V301-INCIDENT-SET\x00"
PASS = "VERIFIED_PINNED_INCIDENT_SET_INFORMATIONAL_HOLD"


def set_pin(pins):
    if (type(pins) is not tuple or len(pins) > MAX_INCIDENTS
            or not all(_pin(p) for p in pins)
            or tuple(sorted(set(pins))) != pins):
        raise ValueError("invalid incident set")
    return _hash(SET_DOMAIN + _canonical(list(pins)))


def subject(*, federation_id, federation_roster_pin, registry_roster_pin,
            observer_a_pin, observer_b_pin, anchor_keys, pins, previous_pins):
    if (not all(_pin(p) for p in (federation_id, federation_roster_pin,
                registry_roster_pin, observer_a_pin, observer_b_pin))
            or observer_a_pin == observer_b_pin):
        raise ValueError("invalid incident scope")
    current, previous = set_pin(pins), set_pin(previous_pins)
    if not set(previous_pins) <= set(pins):
        raise ValueError("incident rollback")
    return dict(version=1, scope="RIO-V30.1-INCIDENT-SET-CHECKPOINT",
        federation_id=federation_id, federation_roster_sha256=federation_roster_pin,
        registry_roster_sha256=registry_roster_pin,
        observer_roster_sha256=sorted((observer_a_pin, observer_b_pin)),
        anchor_roster_sha256=roster(anchor_keys),
        count=len(pins), set_sha256=current,
        previous_count=len(previous_pins), previous_set_sha256=previous,
        go13="HOLD", authorization="DENY")


def _local_pins(db, common, observers):
    if not db.in_transaction:
        raise ValueError("invalid audit runtime")
    objects = db.execute("SELECT type FROM main.sqlite_master WHERE name=?",
                         (TABLE,)).fetchall()
    if not objects:
        return ()
    if objects != [("table",)]:
        raise ValueError("invalid incident storage")
    rows = db.execute("SELECT pin, CASE WHEN length(evidence)<=65536 THEN evidence "
        "ELSE NULL END FROM main."+TABLE+" ORDER BY pin LIMIT ?",
        (MAX_INCIDENTS+1,)).fetchall()
    if len(rows) > MAX_INCIDENTS:
        raise ValueError("incident capacity")
    pins = []
    for pin, raw in rows:
        if (not _pin(pin) or type(raw) is not bytes
                or _hash(INCIDENT_DOMAIN+raw) != pin):
            raise ValueError("incident digest")
        saved = _envelope(raw, MAX_INCIDENT_BYTES)
        evidence = saved["observations"]
        if type(evidence) is not list or len(evidence) != 2:
            raise ValueError("invalid observations")
        config = dict(common)
        for label, item in zip(("a","b"), evidence):
            if type(item) is not dict or set(item) != {"roster_sha256","observation_sha256","raw_hex"}:
                raise ValueError("invalid stored observation")
            key_pin = item["roster_sha256"]
            hex_data = item["raw_hex"]
            if (type(hex_data) is not str or not 2 <= len(hex_data) <= 16384
                    or len(hex_data)%2):
                raise ValueError("invalid observation encoding")
            config.update({f"observer_{label}_keys":observers[key_pin],
                f"expected_observer_{label}_roster_sha256":key_pin,
                f"observation_{label}_raw":bytes.fromhex(hex_data),
                f"expected_observation_{label}_sha256":item["observation_sha256"]})
        rebuilt, rebuilt_pin = incident(**config)
        if rebuilt != raw or rebuilt_pin != pin:
            raise ValueError("incident reconstruction divergence")
        pins.append(pin)
    result = tuple(pins)
    set_pin(result)
    return result


def verify_in_transaction(*, db, federation_id, federation_keys,
        federation_roster_pin, registry_keys, registry_roster_pin,
        observer_a_keys, observer_b_keys, observer_a_pin, observer_b_pin,
        anchor_keys, anchor_roster_pin, checkpoint_raw, expected_checkpoint_sha256,
        expected_set_sha256, expected_count, previous_pins, expected_previous_set_sha256):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False, "INVALID_INCIDENT_CHECKPOINT_RUNTIME"
        if (not all(_pin(p) for p in (federation_id, federation_roster_pin,
                registry_roster_pin, observer_a_pin, observer_b_pin, anchor_roster_pin,
                expected_checkpoint_sha256, expected_set_sha256, expected_previous_set_sha256))
                or type(expected_count) is not int or not 0 <= expected_count <= MAX_INCIDENTS):
            return False, "INVALID_INCIDENT_CHECKPOINT"
        names, public = set(), set()
        copies = []
        for keys, pin in ((federation_keys,federation_roster_pin),
                (registry_keys,registry_roster_pin),(observer_a_keys,observer_a_pin),
                (observer_b_keys,observer_b_pin),(anchor_keys,anchor_roster_pin)):
            if type(keys) is not dict:
                return False, "INVALID_INCIDENT_CHECKPOINT"
            keys = dict(keys)
            if roster(keys) != pin:
                return False, "INCIDENT_CHECKPOINT_ROSTER_DIVERGENCE"
            if names & set(keys) or public & set(keys.values()):
                return False, "INCIDENT_CHECKPOINT_WITNESS_REUSE"
            names.update(keys)
            public.update(keys.values())
            copies.append(keys)
        fk, rk, a, b, ak = copies
        if set_pin(previous_pins) != expected_previous_set_sha256:
            return False, "INCIDENT_CHECKPOINT_PRIOR_ANCHOR_DIVERGENCE"
        common = dict(federation_id=federation_id, federation_keys=fk,
                      federation_roster_pin=federation_roster_pin, registry_keys=rk,
                      registry_roster_pin=registry_roster_pin)
        pins = _local_pins(db, common, {observer_a_pin:a, observer_b_pin:b})
        if not set(previous_pins) <= set(pins):
            return False, "INCIDENT_SET_ROLLBACK"
        if len(pins) != expected_count or set_pin(pins) != expected_set_sha256:
            return False, "INCIDENT_SET_ANCHOR_DIVERGENCE"
        expected = subject(federation_id=federation_id,
            federation_roster_pin=federation_roster_pin, registry_roster_pin=registry_roster_pin,
            observer_a_pin=observer_a_pin, observer_b_pin=observer_b_pin,
            anchor_keys=ak, pins=pins, previous_pins=previous_pins)
        verify_envelope(_envelope(checkpoint_raw,8192), expected_checkpoint_sha256,
                        ak, DOMAIN, expected)
        return True, PASS
    except ERRORS:
        return False, "INVALID_INCIDENT_CHECKPOINT"


def inspect(*, db, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "INVALID_INCIDENT_CHECKPOINT_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db, **config)
    except ERRORS:
        return False, "INVALID_INCIDENT_CHECKPOINT"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
