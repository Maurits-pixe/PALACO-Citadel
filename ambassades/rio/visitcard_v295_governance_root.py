"""RIO v29.5 constitutional root continuity, read-only HOLD.

Fixed independently pinned governance pair, historical constitutional roots.
No automatic activation or external anchor advancement.
"""
import sqlite3

from visitcard_v291_publication_history import (
    history_pin, _envelope, MAX_PUBLICATIONS,
)
from visitcard_v290_publication_recovery import (
    TABLE, DOMAIN, subject as publication_subject, MAX_RECEIPT_BYTES,
)
from visitcard_v289_producer_checkpoint import (
    verify_in_transaction as verify_checkpoint, PASS as CHECKPOINT_PASS,
    RECOVERY, MAX_CHECKPOINT_BYTES, _count,
)
from visitcard_v288_producer_journal import _history, _hash, ZERO
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v272_checkpoint_witness_succession import encoded, decoded
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

OUT = b"PALACO-RIO-V292-PUBLISHER-SUCCESSION-OUT\x00"
IN = b"PALACO-RIO-V292-PUBLISHER-SUCCESSION-IN\x00"
CHAIN = b"PALACO-RIO-V292-PUBLISHER-SUCCESSION-HISTORY\x00"
MAX_ROTATION_BYTES = 16384
PASS = "VERIFIED_GOVERNANCE_ROOT_CONTINUITY_INFORMATIONAL_HOLD"
ROOT_DOMAIN = b"PALACO-RIO-V295-GOVERNANCE-ROOT\x00"
ROOT_IN = b"PALACO-RIO-V295-CONSTITUTION-IN\x00"
ROOT_CHAIN = b"PALACO-RIO-V295-ROOT-HISTORY\x00"


def root_pin(raws):
    if (type(raws) is not tuple or len(raws) >= MAX_PUBLICATIONS
            or any(type(raw) is not bytes or not 1 <= len(raw) <= MAX_ROTATION_BYTES
                   for raw in raws)):
        raise ValueError("invalid root history")
    return _hash(ROOT_CHAIN + _canonical([_hash(raw) for raw in raws]))


def root_subject(*, governance_keys, reason, authority_prefix_pin,
                 publisher_prefix_pin, **transition):
    if (type(reason) is not str or reason not in ("PLANNED", "KEY_LOSS", "KEY_COMPROMISE")
            or not all(_pin(p) for p in (authority_prefix_pin, publisher_prefix_pin))):
        raise ValueError("invalid root transition")
    return dict(subject(**transition), scope="RIO-V29.5-CONSTITUTIONAL-ROOT",
                governance_roster_sha256=roster(governance_keys),
                authority_prefix_sha256=authority_prefix_pin,
                publisher_prefix_sha256=publisher_prefix_pin,
                reason=reason, revocation="PERMANENT")
AUTH_DOMAIN = b"PALACO-RIO-V294-RECOVERY-AUTHORITY-CONSTITUTION\x00"
AUTH_IN = b"PALACO-RIO-V294-RECOVERY-AUTHORITY-IN\x00"
AUTH_CHAIN = b"PALACO-RIO-V294-RECOVERY-AUTHORITY-HISTORY\x00"


def authority_pin(raws):
    if (type(raws) is not tuple or len(raws) >= MAX_PUBLICATIONS
            or any(type(raw) is not bytes or not 1 <= len(raw) <= MAX_ROTATION_BYTES
                   for raw in raws)):
        raise ValueError("invalid authority history")
    return _hash(AUTH_CHAIN + _canonical([_hash(raw) for raw in raws]))


def authority_subject(*, constitution_keys, reason, **transition):
    if type(reason) is not str or reason not in ("PLANNED", "KEY_LOSS", "KEY_COMPROMISE"):
        raise ValueError("invalid authority reason")
    return dict(subject(**transition), scope="RIO-V29.4-RECOVERY-AUTHORITY",
                constitution_roster_sha256=roster(constitution_keys),
                reason=reason, revocation="PERMANENT")
RECOVERY_OUT = b"PALACO-RIO-V293-CONSTITUTIONAL-RECOVERY\x00"
RECOVERY_IN = b"PALACO-RIO-V293-INCOMING-PUBLISHER\x00"


def succession_pin(raws):
    if (type(raws) is not tuple or len(raws) >= MAX_PUBLICATIONS
            or any(type(raw) is not bytes or not 1 <= len(raw) <= MAX_ROTATION_BYTES
                   for raw in raws)):
        raise ValueError("invalid succession bytes")
    return _hash(CHAIN + _canonical([_hash(raw) for raw in raws]))


def subject(*, producer_id, registry_identity, genesis_pin, generation,
            effective_publication, previous_receipt_pin, previous_rotation_pin,
            old_keys, new_keys):
    if (not all(_pin(p) for p in (producer_id, registry_identity, genesis_pin,
                                  previous_receipt_pin, previous_rotation_pin))
            or type(generation) is not int or not 1 <= generation < MAX_PUBLICATIONS
            or type(effective_publication) is not int
            or not 2 <= effective_publication <= MAX_PUBLICATIONS
            or (generation == 1) != (previous_rotation_pin == ZERO)
            or previous_receipt_pin == ZERO
            or set(old_keys) & set(new_keys)
            or set(old_keys.values()) & set(new_keys.values())):
        raise ValueError("invalid rotation")
    return dict(version=1, scope="RIO-V29.2-PUBLISHER-SUCCESSION",
        producer_id=producer_id, registry_identity=registry_identity,
        genesis_sha256=genesis_pin, generation=generation,
        effective_publication=effective_publication,
        previous_receipt_sha256=previous_receipt_pin,
        previous_rotation_sha256=previous_rotation_pin,
        old_roster=encoded(old_keys), new_roster=encoded(new_keys),
        retired_roster_sha256=roster(old_keys), go13="HOLD")


def emergency_subject(*, recovery_keys, reason, **transition):
    if type(reason) is not str or reason not in ("KEY_LOSS", "KEY_COMPROMISE"):
        raise ValueError("invalid emergency reason")
    return dict(subject(**transition), scope="RIO-V29.3-EMERGENCY-PUBLISHER-RECOVERY",
                recovery_roster_sha256=roster(recovery_keys),
                reason=reason, revocation="PERMANENT")


def verify_in_transaction(*, db, producer_id, registry_identity, checkpoints,
        expected_genesis_sha256, expected_history_sha256, expected_end_receipt_sha256,
        expected_publication_count, minimum_publication_count, trusted_prefix_sha256,
        minimum_journal_count, checkpoint_keys, checkpoint_roster_pin,
        initial_publisher_keys, initial_publisher_roster_pin,
        rotations, expected_succession_sha256, minimum_rotation_count,
        trusted_succession_prefix_sha256, expected_current_roster_sha256,
        recovery_keys, expected_recovery_roster_sha256,
        constitution_keys, constitution_roster_pin, authority_rotations,
        expected_authority_sha256, minimum_authority_count,
        trusted_authority_prefix_sha256, expected_current_recovery_roster_sha256,
        governance_keys, governance_roster_pin, root_rotations, expected_root_sha256,
        minimum_root_count, trusted_root_prefix_sha256, expected_current_constitution_roster_sha256):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False, "INVALID_ROTATED_PUBLICATION_RUNTIME"
        if (not all(_pin(p) for p in (producer_id, registry_identity,
                expected_genesis_sha256, expected_history_sha256,
                expected_end_receipt_sha256, trusted_prefix_sha256,
                checkpoint_roster_pin, initial_publisher_roster_pin,
                expected_succession_sha256, trusted_succession_prefix_sha256,
                expected_current_roster_sha256, expected_recovery_roster_sha256,
                constitution_roster_pin, expected_authority_sha256,
                trusted_authority_prefix_sha256, expected_current_recovery_roster_sha256,
                governance_roster_pin, expected_root_sha256, trusted_root_prefix_sha256,
                expected_current_constitution_roster_sha256))
                or type(expected_publication_count) is not int
                or type(minimum_publication_count) is not int
                or not 1 <= minimum_publication_count <= expected_publication_count <= MAX_PUBLICATIONS
                or not _count(minimum_journal_count)
                or type(checkpoints) is not tuple
                or len(checkpoints) != expected_publication_count + 1
                or type(rotations) is not tuple
                or type(minimum_rotation_count) is not int
                or not 0 <= minimum_rotation_count <= len(rotations) < expected_publication_count
                or type(checkpoint_keys) is not dict or len(checkpoint_keys) != 2
                or type(initial_publisher_keys) is not dict or len(initial_publisher_keys) != 2
                or type(recovery_keys) is not dict or len(recovery_keys) != 2
                or type(constitution_keys) is not dict or len(constitution_keys) != 2
                or type(authority_rotations) is not tuple
                or type(minimum_authority_count) is not int
                or not 0 <= minimum_authority_count <= len(authority_rotations) < expected_publication_count
                or type(governance_keys) is not dict or len(governance_keys) != 2
                or type(root_rotations) is not tuple or type(minimum_root_count) is not int
                or not 0 <= minimum_root_count <= len(root_rotations) < expected_publication_count):
            return False, "INVALID_ROTATED_PUBLICATION_HISTORY"
        ck, current = dict(checkpoint_keys), dict(initial_publisher_keys)
        rk = dict(recovery_keys)
        if roster(rk) != expected_recovery_roster_sha256:
            return False, "EMERGENCY_RECOVERY_ROSTER_DIVERGENCE"
        if roster(ck) != checkpoint_roster_pin or roster(current) != initial_publisher_roster_pin:
            return False, "ROTATED_PUBLICATION_ROSTER_DIVERGENCE"
        if (succession_pin(rotations) != expected_succession_sha256
                or succession_pin(rotations[:minimum_rotation_count]) != trusted_succession_prefix_sha256):
            return False, "PUBLICATION_SUCCESSION_ANCHOR_DIVERGENCE"
        state = _history(db, producer_id, registry_identity)
        if state["policy"] is None:
            return False, "INVALID_ROTATED_PUBLICATION_HISTORY"
        producer_pins = state["revoked"] | {state["policy"]["key_sha256"]}
        if (set(ck) & set(current) or set(ck.values()) & set(current.values())
                or any(_hash(key) in producer_pins for key in (*ck.values(), *current.values()))):
            return False, "PUBLICATION_SUCCESSION_WITNESS_REUSE"
        seen_names = set(ck) | set(current)
        seen_keys = set(ck.values()) | set(current.values())
        if (set(rk) & seen_names or set(rk.values()) & seen_keys
                or any(_hash(key) in producer_pins for key in rk.values())):
            return False, "EMERGENCY_RECOVERY_WITNESS_REUSE"
        seen_names.update(rk)
        seen_keys.update(rk.values())
        ak = dict(constitution_keys)
        if roster(ak) != constitution_roster_pin:
            return False, "CONSTITUTION_ROSTER_DIVERGENCE"
        if (set(ak) & seen_names or set(ak.values()) & seen_keys
                or any(_hash(key) in producer_pins for key in ak.values())):
            return False, "CONSTITUTION_WITNESS_REUSE"
        seen_names.update(ak)
        seen_keys.update(ak.values())
        gk = dict(governance_keys)
        if roster(gk) != governance_roster_pin:
            return False, "GOVERNANCE_ROSTER_DIVERGENCE"
        if (set(gk) & seen_names or set(gk.values()) & seen_keys
                or any(_hash(key) in producer_pins for key in gk.values())):
            return False, "GOVERNANCE_WITNESS_REUSE"
        seen_names.update(gk)
        seen_keys.update(gk.values())
        if (root_pin(root_rotations) != expected_root_sha256
                or root_pin(root_rotations[:minimum_root_count]) != trusted_root_prefix_sha256):
            return False, "CONSTITUTION_ROOT_ANCHOR_DIVERGENCE"
        root_schedule = {}
        last_effective = 1
        for raw in root_rotations:
            event = _envelope(raw, MAX_ROTATION_BYTES)
            if set(event) != {"governance", "incoming"}:
                return False, "INVALID_CONSTITUTION_ROOT_EVENT"
            effective = event["incoming"]["payload"]["effective_publication"]
            if (type(effective) is not int
                    or not last_effective < effective <= expected_publication_count):
                return False, "CONSTITUTION_ROOT_ORDER"
            new_root = decoded(event["incoming"]["payload"]["new_roster"])
            if (set(new_root) & seen_names or set(new_root.values()) & seen_keys
                    or any(_hash(key) in producer_pins for key in new_root.values())):
                return False, "CONSTITUTION_ROOT_RETIRED_OR_RESERVED"
            seen_names.update(new_root)
            seen_keys.update(new_root.values())
            root_schedule[effective] = (raw, event, new_root)
            last_effective = effective
        if (authority_pin(authority_rotations) != expected_authority_sha256
                or authority_pin(authority_rotations[:minimum_authority_count])
                    != trusted_authority_prefix_sha256):
            return False, "RECOVERY_AUTHORITY_ANCHOR_DIVERGENCE"
        # Reserve every historical recovery identity before publisher replay.
        authority_schedule = {}
        last_effective = 1
        for raw in authority_rotations:
            event = _envelope(raw, MAX_ROTATION_BYTES)
            if set(event) != {"constitution", "incoming"}:
                return False, "INVALID_RECOVERY_AUTHORITY_EVENT"
            effective = event["incoming"]["payload"]["effective_publication"]
            if (type(effective) is not int
                    or not last_effective < effective <= expected_publication_count):
                return False, "RECOVERY_AUTHORITY_ORDER"
            new_recovery = decoded(event["incoming"]["payload"]["new_roster"])
            if (set(new_recovery) & seen_names or set(new_recovery.values()) & seen_keys
                    or any(_hash(key) in producer_pins for key in new_recovery.values())):
                return False, "RECOVERY_AUTHORITY_RETIRED_OR_RESERVED"
            seen_names.update(new_recovery)
            seen_keys.update(new_recovery.values())
            authority_schedule[effective] = (raw, event, new_recovery)
            last_effective = effective
        rows = db.execute("SELECT previous_pin,current_pin,receipt_pin,"
            " CASE WHEN length(receipt)<=8192 THEN receipt ELSE NULL END FROM main."
            + TABLE + " LIMIT ?", (MAX_PUBLICATIONS + 1,)).fetchall()
        if len(rows) != expected_publication_count:
            return False, "PUBLICATION_HISTORY_COUNT_DIVERGENCE"
        by_previous = {row[0]: row for row in rows}
        if len(by_previous) != len(rows):
            return False, "PUBLICATION_HISTORY_FORK"
        cp = []
        for raw in checkpoints:
            env = _envelope(raw, MAX_CHECKPOINT_BYTES)
            count = env["payload"]["count"]
            if not _count(count) or (cp and count <= cp[-1][1]):
                return False, "PUBLICATION_HISTORY_CHECKPOINT_ORDER"
            cp.append((_hash(raw), count, raw))
        if cp[0][:2] != (expected_genesis_sha256, 1) or cp[-1][1] < minimum_journal_count:
            return False, "PUBLICATION_HISTORY_CHECKPOINT_ANCHOR_DIVERGENCE"
        common = dict(db=db, producer_id=producer_id, registry_identity=registry_identity,
                      witness_keys=ck, expected_roster_sha256=checkpoint_roster_pin)
        for index, (pin, count, raw) in enumerate(cp):
            final = index == len(cp) - 1
            result = verify_checkpoint(**common, checkpoint_raw=raw,
                expected_checkpoint_sha256=pin, expected_count=count,
                minimum_count=minimum_journal_count if final else count)
            if result != ((True, CHECKPOINT_PASS) if final else (False, RECOVERY)):
                return False, "PUBLICATION_HISTORY_CHECKPOINT_DIVERGENCE"
        schedule = {}
        last_effective = 1
        for raw in rotations:
            event = _envelope(raw, MAX_ROTATION_BYTES)
            if set(event) not in ({"outgoing", "incoming"}, {"recovery", "incoming"}):
                return False, "INVALID_PUBLICATION_SUCCESSION"
            effective = event["incoming"]["payload"]["effective_publication"]
            if (type(effective) is not int
                    or not last_effective < effective <= expected_publication_count):
                return False, "PUBLICATION_SUCCESSION_ORDER"
            schedule[effective] = (raw, event)
            last_effective = effective
        pins = []
        rotation_pin = ZERO
        generation = 0
        authority_generation = 0
        previous_authority_pin = ZERO
        root_generation = 0
        previous_root_pin = ZERO
        for index, (old, new) in enumerate(zip(cp, cp[1:]), 1):
            if index in root_schedule:
                raw, event, new_root = root_schedule[index]
                if (minimum_publication_count < index - 1
                        or minimum_root_count < root_generation
                        or minimum_authority_count < authority_generation
                        or minimum_rotation_count < generation):
                    return False, "CONSTITUTION_ROOT_PREDECESSOR_NOT_ANCHORED"
                root_generation += 1
                expected = root_subject(producer_id=producer_id, registry_identity=registry_identity,
                    genesis_pin=expected_genesis_sha256, generation=root_generation,
                    effective_publication=index, previous_receipt_pin=pins[-1],
                    previous_rotation_pin=previous_root_pin, old_keys=ak, new_keys=new_root,
                    governance_keys=gk, reason=event["incoming"]["payload"]["reason"],
                    authority_prefix_pin=authority_pin(authority_rotations[:authority_generation]),
                    publisher_prefix_pin=succession_pin(rotations[:generation]))
                verify_envelope(event["governance"], _hash(_canonical(event["governance"])),
                                gk, ROOT_DOMAIN, expected)
                verify_envelope(event["incoming"], _hash(_canonical(event["incoming"])),
                                new_root, ROOT_IN, expected)
                ak = new_root
                previous_root_pin = _hash(raw)
            if index in authority_schedule:
                raw, event, new_recovery = authority_schedule[index]
                if (minimum_publication_count < index - 1
                        or minimum_authority_count < authority_generation
                        or minimum_rotation_count < generation):
                    return False, "RECOVERY_AUTHORITY_PREDECESSOR_NOT_ANCHORED"
                authority_generation += 1
                expected = authority_subject(producer_id=producer_id, registry_identity=registry_identity,
                    genesis_pin=expected_genesis_sha256, generation=authority_generation,
                    effective_publication=index, previous_receipt_pin=pins[-1],
                    previous_rotation_pin=previous_authority_pin, old_keys=rk,
                    new_keys=new_recovery, constitution_keys=ak,
                    reason=event["incoming"]["payload"]["reason"])
                verify_envelope(event["constitution"], _hash(_canonical(event["constitution"])),
                                ak, AUTH_DOMAIN, expected)
                verify_envelope(event["incoming"], _hash(_canonical(event["incoming"])),
                                new_recovery, AUTH_IN, expected)
                rk = new_recovery
                previous_authority_pin = _hash(raw)
            if index in schedule:
                raw, event = schedule[index]
                new_keys = decoded(event["incoming"]["payload"]["new_roster"])
                if (set(new_keys) & seen_names or set(new_keys.values()) & seen_keys
                        or any(_hash(key) in producer_pins for key in new_keys.values())):
                    return False, "PUBLICATION_SUCCESSION_RETIRED_OR_RESERVED_WITNESS"
                generation += 1
                transition = dict(producer_id=producer_id, registry_identity=registry_identity,
                    genesis_pin=expected_genesis_sha256, generation=generation,
                    effective_publication=index, previous_receipt_pin=pins[-1],
                    previous_rotation_pin=rotation_pin, old_keys=current, new_keys=new_keys)
                if "recovery" in event:
                    # Recovery must extend externally anchored pre-emergency history.
                    if (minimum_publication_count < index - 1
                            or minimum_rotation_count < generation - 1):
                        return False, "EMERGENCY_RECOVERY_PREDECESSOR_NOT_ANCHORED"
                    expected = emergency_subject(recovery_keys=rk,
                        reason=event["incoming"]["payload"]["reason"], **transition)
                    verify_envelope(event["recovery"], _hash(_canonical(event["recovery"])),
                                    rk, RECOVERY_OUT, expected)
                    verify_envelope(event["incoming"], _hash(_canonical(event["incoming"])),
                                    new_keys, RECOVERY_IN, expected)
                else:
                    expected = subject(**transition)
                    verify_envelope(event["outgoing"], _hash(_canonical(event["outgoing"])),
                                    current, OUT, expected)
                    verify_envelope(event["incoming"], _hash(_canonical(event["incoming"])),
                                    new_keys, IN, expected)
                current = new_keys
                seen_names.update(current)
                seen_keys.update(current.values())
                rotation_pin = _hash(raw)
            row = by_previous.pop(old[0], None)
            if row is None or row[1] != new[0] or not _pin(row[2]):
                return False, "PUBLICATION_HISTORY_LINK_DIVERGENCE"
            receipt = _envelope(row[3], MAX_RECEIPT_BYTES)
            expected = publication_subject(producer_id=producer_id,
                registry_identity=registry_identity, previous_pin=old[0],
                previous_count=old[1], current_pin=new[0], current_count=new[1],
                checkpoint_roster_pin=checkpoint_roster_pin, publisher_keys=current)
            verify_envelope(receipt, row[2], current, DOMAIN, expected)
            pins.append(row[2])
        if (root_generation != len(root_rotations)
                or roster(ak) != expected_current_constitution_roster_sha256):
            return False, "CONSTITUTION_ROOT_END_DIVERGENCE"
        if (authority_generation != len(authority_rotations)
                or roster(rk) != expected_current_recovery_roster_sha256):
            return False, "RECOVERY_AUTHORITY_END_DIVERGENCE"
        if by_previous or generation != len(rotations) or roster(current) != expected_current_roster_sha256:
            return False, "PUBLICATION_SUCCESSION_END_DIVERGENCE"
        if (history_pin(pins) != expected_history_sha256
                or pins[-1] != expected_end_receipt_sha256
                or history_pin(pins[:minimum_publication_count]) != trusted_prefix_sha256):
            return False, "PUBLICATION_HISTORY_ANCHOR_DIVERGENCE"
        return True, PASS
    except ERRORS:
        return False, "INVALID_ROTATED_PUBLICATION_HISTORY"


def inspect(*, db, **config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False, "INVALID_ROTATED_PUBLICATION_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db, **config)
    except ERRORS:
        return False, "INVALID_ROTATED_PUBLICATION_HISTORY"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args, **kwargs):
    return False
