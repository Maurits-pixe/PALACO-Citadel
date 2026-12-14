"""RIO v31.0 constitutional emergency authority succession; read-only HOLD.

Replay original signed lifecycle prefixes in a private database. The
current ledger remains independently verified; no keys are persisted.
"""
import sqlite3

from cryptography.exceptions import InvalidTag
from visitcard_v306_key_rotation import TABLE, _row, _verified, _frame, REPLAY_FIELDS
from visitcard_v305_encrypted_archive_ledger import (
    replay, verify_in_transaction as verify_ledger, PASS as LEDGER_PASS,
)
from visitcard_v304_encrypted_custody import TABLE as ORIGINAL, _stored, key_pin
from visitcard_v303_historical_archive import RECEIPTS, live_receipt, MAX_ARCHIVES, MAX_ARCHIVE_BYTES
from visitcard_v288_producer_journal import _hash
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v256_snapshot_admission import _pin
from visitcard_v272_checkpoint_witness_succession import decoded
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

DOMAIN=b"PALACO-RIO-V310-ROTATION-LEDGER-CHECKPOINT\x00"
AUTH_GOV=b"PALACO-RIO-V310-AUTHORITY-GOVERNANCE\x00"
AUTH_IN=b"PALACO-RIO-V310-AUTHORITY-INCOMING\x00"
AUTH_CHAIN=b"PALACO-RIO-V310-AUTHORITY-CHAIN\x00"
EMERGENCY=b"PALACO-RIO-V309-CONSTITUTIONAL-EMERGENCY\x00"
EMERGENCY_IN=b"PALACO-RIO-V309-EMERGENCY-INCOMING\x00"
OUT=b"PALACO-RIO-V308-RECOVERY-SUCCESSION-OUT\x00"
IN=b"PALACO-RIO-V308-RECOVERY-SUCCESSION-IN\x00"
CHAIN=b"PALACO-RIO-V308-RECOVERY-SUCCESSION-CHAIN\x00"
MAX_SUCCESSIONS=63
ZERO="0"*64
SET_DOMAIN=b"PALACO-RIO-V307-ROTATION-SET\x00"
PASS="VERIFIED_CONSTITUTIONAL_AUTHORITY_SUCCESSION_INFORMATIONAL_HOLD"


def set_pin(entries):
    if (type(entries) is not tuple or len(entries)>MAX_ARCHIVES
            or any(type(e) is not tuple or len(e)!=4 or not all(_pin(p) for p in e)
                   for e in entries)
            or tuple(sorted(entries))!=entries or len({e[0] for e in entries})!=len(entries)
            or len({e[1] for e in entries})!=len(entries)):
        raise ValueError("invalid rotation set")
    return _hash(SET_DOMAIN+_canonical(entries))


def succession_pin(raws):
    if (type(raws) is not tuple or len(raws)>MAX_SUCCESSIONS
            or any(type(r) is not bytes or not 1<=len(r)<=16384 for r in raws)):
        raise ValueError("invalid succession history")
    return _hash(CHAIN+_canonical([_hash(r) for r in raws]))


def transition(*, federation_id, generation, effective_count, lifecycle_prefix,
               previous_pin, outgoing_keys, incoming_keys, retired):
    if (not all(_pin(p) for p in (federation_id,lifecycle_prefix,previous_pin))
            or type(generation) is not int or not 1<=generation<=MAX_SUCCESSIONS
            or type(effective_count) is not int or not 2<=effective_count<=192
            or (generation==1)!=(previous_pin==ZERO)
            or type(retired) is not tuple or len(retired)>2*MAX_SUCCESSIONS
            or tuple(sorted(set(retired)))!=retired or not all(_pin(p) for p in retired)):
        raise ValueError("invalid succession")
    return dict(version=1,scope="RIO-V30.8-RECOVERY-WITNESS-SUCCESSION",
        federation_id=federation_id,generation=generation,effective_count=effective_count,
        lifecycle_prefix_sha256=lifecycle_prefix,previous_sha256=previous_pin,
        outgoing_roster_sha256=roster(outgoing_keys),
        incoming_roster_sha256=roster(incoming_keys),
        new_roster={n:k.hex() for n,k in incoming_keys.items()},
        retired_key_sha256=list(retired),go13="HOLD",authorization="DENY")


def emergency_subject(*, authority_keys, reason, preserved_entries, **fields):
    if type(reason) is not str or reason not in ("KEY_LOSS","KEY_COMPROMISE"):
        raise ValueError("invalid emergency reason")
    p=transition(**fields)
    p.update(scope="RIO-V30.9-CONSTITUTIONAL-EMERGENCY",
             authority_roster_sha256=roster(authority_keys),reason=reason,
             preserved_count=len(preserved_entries),
             preserved_set_sha256=set_pin(preserved_entries),revocation="PERMANENT")
    return p


def authority_pin(raws):
    if (type(raws) is not tuple or len(raws)>MAX_SUCCESSIONS
            or any(type(r) is not bytes or not 1<=len(r)<=16384 for r in raws)):
        raise ValueError("invalid authority history")
    return _hash(AUTH_CHAIN+_canonical([_hash(r) for r in raws]))


def authority_subject(*, governance_keys, reason, recovery_prefix_pin,
                      recovery_prefix_count, **fields):
    if (type(reason) is not str or reason not in ("PLANNED","KEY_LOSS","KEY_COMPROMISE")
            or not _pin(recovery_prefix_pin) or type(recovery_prefix_count) is not int
            or not 0<=recovery_prefix_count<=MAX_SUCCESSIONS):
        raise ValueError("invalid authority transition")
    p=transition(**fields)
    p.update(scope="RIO-V31.0-EMERGENCY-AUTHORITY-SUCCESSION",
        governance_roster_sha256=roster(governance_keys),reason=reason,
        recovery_prefix_sha256=recovery_prefix_pin,
        recovery_prefix_count=recovery_prefix_count,revocation="PERMANENT")
    return p


def _authority_schedule(*, ledger, initial, reserved, governance, history,
        expected_authority_sha256, minimum_authority_count,
        trusted_authority_prefix_sha256, expected_current_authority_roster_sha256,
        rotations, minimum_succession_count):
    if (not all(_pin(p) for p in (expected_authority_sha256,
                trusted_authority_prefix_sha256,expected_current_authority_roster_sha256))
            or type(history) is not tuple or type(minimum_authority_count) is not int
            or not 0<=minimum_authority_count<=len(history)<=MAX_SUCCESSIONS
            or authority_pin(history)!=expected_authority_sha256
            or authority_pin(history[:minimum_authority_count])!=trusted_authority_prefix_sha256
            or type(minimum_succession_count) is not int
            or not 0<=minimum_succession_count<=len(rotations)<=MAX_SUCCESSIONS):
        raise ValueError("authority anchors")
    names,public=set(),set()
    for keys in (*reserved,governance,initial):
        roster(keys)
        if names&set(keys) or public&set(keys.values()):
            raise ValueError("authority role reuse")
        names.update(keys)
        public.update(keys.values())
    schedule=[(1,initial)]
    active=initial
    retired=set()
    previous=ZERO
    # The recovery chain is fully signature-verified by _schedule next.
    # Here only extract exact boundary positions for prefix binding.
    positions=[]
    for raw in rotations:
        event=_envelope(raw,16384)
        count=event["incoming"]["payload"]["effective_count"]
        if type(count) is not int or not 2<=count<=ledger["expected_count"]:
            raise ValueError("invalid recovery boundary")
        if positions and count<=positions[-1]:
            raise ValueError("unordered recovery boundary")
        positions.append(count)
    for generation,raw in enumerate(history,1):
        event=_envelope(raw,16384)
        if set(event)!={"governance","incoming"}:
            raise ValueError("invalid authority event")
        p=event["incoming"]["payload"]
        incoming=decoded(p["new_roster"])
        effective=p["effective_count"]
        if (type(effective) is not int or not schedule[-1][0]<effective<=ledger["expected_count"]
                or ledger["minimum_count"]<effective-1
                or minimum_authority_count<generation-1
                or names&set(incoming) or public&set(incoming.values())):
            raise ValueError("unanchored authority boundary or key reuse")
        prefix_count=sum(c<effective for c in positions)
        if minimum_succession_count<prefix_count:
            raise ValueError("unanchored recovery predecessor")
        retired.update(_hash(k) for k in active.values())
        expected=authority_subject(governance_keys=governance,reason=p["reason"],
            recovery_prefix_pin=succession_pin(rotations[:prefix_count]),
            recovery_prefix_count=prefix_count,federation_id=ledger["federation_id"],
            generation=generation,effective_count=effective,
            lifecycle_prefix=_hash(ledger["events"][effective-2]),
            previous_pin=previous,outgoing_keys=active,incoming_keys=incoming,
            retired=tuple(sorted(retired)))
        for label,keys,domain in (("governance",governance,AUTH_GOV),("incoming",incoming,AUTH_IN)):
            envelope=event[label]
            verify_envelope(envelope,_hash(_canonical(envelope)),keys,domain,expected)
        names.update(incoming)
        public.update(incoming.values())
        active=incoming
        schedule.append((effective,active))
        previous=_hash(raw)
    if roster(active)!=expected_current_authority_roster_sha256:
        raise ValueError("terminal authority divergence")
    return schedule


def _schedule(*, ledger, initial, reserved, rotations, expected_succession_sha256,
              minimum_succession_count, trusted_succession_prefix_sha256,
              expected_current_recovery_roster_sha256, authority_schedule, entries,
              previous_entries, historical_checkpoints):
    if (not all(_pin(p) for p in (expected_succession_sha256,
                trusted_succession_prefix_sha256,expected_current_recovery_roster_sha256))
            or type(minimum_succession_count) is not int
            or type(rotations) is not tuple
            or not 0<=minimum_succession_count<=len(rotations)<=MAX_SUCCESSIONS
            or succession_pin(rotations)!=expected_succession_sha256
            or succession_pin(rotations[:minimum_succession_count])!=trusted_succession_prefix_sha256):
        raise ValueError("succession anchor divergence")
    names,public=set(),set()
    for keys in (*reserved,initial):
        roster(keys)
        if names&set(keys) or public&set(keys.values()):
            raise ValueError("succession witness reuse")
        names.update(keys)
        public.update(keys.values())
    schedule=[(1,initial)]
    active=initial
    retired=set()
    previous=ZERO
    for generation,raw in enumerate(rotations,1):
        event=_envelope(raw,16384)
        emergency=set(event)=={"authority","incoming"}
        if not emergency and set(event)!={"outgoing","incoming"}:
            raise ValueError("invalid succession envelope")
        p=event["incoming"]["payload"]
        incoming=decoded(p["new_roster"])
        effective=p["effective_count"]
        if (type(effective) is not int or not schedule[-1][0]<effective<=ledger["expected_count"]
                or ledger["minimum_count"]<effective-1
                or names&set(incoming) or public&set(incoming.values())):
            raise ValueError("unanchored succession or historical key reuse")
        retired.update(_hash(k) for k in active.values())
        fields=dict(federation_id=ledger["federation_id"],generation=generation,
            effective_count=effective,lifecycle_prefix=_hash(ledger["events"][effective-2]),
            previous_pin=previous,outgoing_keys=active,incoming_keys=incoming,
            retired=tuple(sorted(retired)))
        if emergency:
            authority_keys=next(keys for boundary,keys in reversed(authority_schedule)
                                if boundary<=effective)
            if minimum_succession_count<generation-1:
                raise ValueError("unanchored emergency predecessor")
            # Freeze every proof claiming a generation before the emergency.
            # Its exact tuple must already belong to the independently pinned
            # prior rotation set. A retired signer cannot add backdated proofs.
            preserved=[]
            for entry in entries:
                checkpoint=_envelope(historical_checkpoints[entry[3]],8192)
                count=checkpoint["payload"]["count"]
                if type(count) is not int or not 1<=count<=ledger["expected_count"]:
                    raise ValueError("invalid historical count")
                if count<effective:
                    preserved.append(entry)
            preserved=tuple(preserved)
            if not set(preserved)<=set(previous_entries):
                raise ValueError("unanchored pre-emergency proof")
            expected=emergency_subject(authority_keys=authority_keys,reason=p["reason"],
                                       preserved_entries=preserved,**fields)
            signatures=(("authority",authority_keys,EMERGENCY),
                        ("incoming",incoming,EMERGENCY_IN))
        else:
            expected=transition(**fields)
            signatures=(("outgoing",active,OUT),("incoming",incoming,IN))
        for label,keys,domain in signatures:
            envelope=event[label]
            verify_envelope(envelope,_hash(_canonical(envelope)),keys,domain,expected)
        names.update(incoming)
        public.update(incoming.values())
        active=incoming
        schedule.append((effective,active))
        previous=_hash(raw)
    if roster(active)!=expected_current_recovery_roster_sha256:
        raise ValueError("current recovery roster divergence")
    return schedule


def subject(*, federation_id, entries, previous_entries, ledger_head,
            ledger_checkpoint_pin, recovery_roster_pin, witness_keys,
            succession_sha256, current_recovery_roster_pin, authority_roster_pin,
            governance_roster_pin, authority_sha256, current_authority_roster_pin):
    if not all(_pin(p) for p in (federation_id,ledger_head,ledger_checkpoint_pin,recovery_roster_pin,
                                    succession_sha256,current_recovery_roster_pin,authority_roster_pin,
                                    governance_roster_pin,authority_sha256,current_authority_roster_pin)):
        raise ValueError("invalid checkpoint scope")
    current,previous=set_pin(entries),set_pin(previous_entries)
    if not set(previous_entries)<=set(entries):
        raise ValueError("rotation rollback")
    return dict(version=1,scope="RIO-V31.0-ROTATION-LEDGER-CHECKPOINT",
        federation_id=federation_id,count=len(entries),set_sha256=current,
        previous_count=len(previous_entries),previous_set_sha256=previous,
        ledger_head_sha256=ledger_head,ledger_checkpoint_sha256=ledger_checkpoint_pin,
        recovery_roster_sha256=recovery_roster_pin,witness_roster_sha256=roster(witness_keys),
        succession_sha256=succession_sha256,current_recovery_roster_sha256=current_recovery_roster_pin,
        authority_roster_sha256=authority_roster_pin,
        governance_roster_sha256=governance_roster_pin,authority_sha256=authority_sha256,
        current_authority_roster_sha256=current_authority_roster_pin,
        go13="HOLD",authorization="DENY")


def _historical_ledger(current, checkpoint_raw, checkpoint_pin):
    if _hash(checkpoint_raw)!=checkpoint_pin:
        raise ValueError("historical checkpoint pin")
    p=_envelope(checkpoint_raw,8192)["payload"]
    count=p["count"]
    if type(count) is not int or not 1<=count<=current["expected_count"]:
        raise ValueError("historical count")
    old=dict(current,events=current["events"][:count],expected_count=count,
        expected_head=p["head_sha256"],minimum_count=p["minimum_count"],
        trusted_prefix_head=p["trusted_prefix_sha256"],checkpoint_raw=checkpoint_raw,
        expected_checkpoint_sha256=checkpoint_pin,expected_set_sha256=p["archive_set_sha256"])
    bindings,_=replay(**{k:old[k] for k in REPLAY_FIELDS})
    old["decryption_keys"]={b["key_sha256"]:current["decryption_keys"][b["key_sha256"]]
                            for b in bindings.values()}
    return old,bindings


def _private_db(db, bindings):
    private=sqlite3.connect(":memory:",isolation_level=None)
    try:
        private.execute("BEGIN")
        private.execute("CREATE TABLE main."+ORIGINAL+
                        " (incident_pin TEXT PRIMARY KEY,package_pin TEXT,package BLOB)")
        private.execute("CREATE TABLE main."+RECEIPTS+
                        " (incident_pin TEXT PRIMARY KEY,attestation BLOB)")
        for pin,b in bindings.items():
            package=_stored(db,pin)
            attestation=live_receipt(db,pin)
            if package is None or package[0]!=b["package_sha256"] or type(attestation) is not bytes:
                raise ValueError("missing historical source")
            private.execute("INSERT INTO main."+ORIGINAL+" VALUES(?,?,?)",(pin,*package))
            private.execute("INSERT INTO main."+RECEIPTS+" VALUES(?,?)",(pin,attestation))
        return private
    except BaseException:
        private.close()
        raise


def verify_in_transaction(*, db, ledger, entries, previous_entries,
        expected_set_sha256, expected_previous_set_sha256, historical_checkpoints,
        rotation_keys, recovery_keys, recovery_roster_pin, witness_keys,
        witness_roster_pin, checkpoint_raw, expected_checkpoint_sha256,
        rotations, expected_succession_sha256, minimum_succession_count,
        trusted_succession_prefix_sha256, expected_current_recovery_roster_sha256,
        authority_keys, authority_roster_pin, governance_keys, governance_roster_pin,
        authority_history, expected_authority_sha256, minimum_authority_count,
        trusted_authority_prefix_sha256, expected_current_authority_roster_sha256):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"INVALID_ROTATION_LEDGER_RUNTIME"
        if (type(ledger) is not dict or "db" in ledger
                or any(type(k) is not dict for k in (historical_checkpoints,rotation_keys,
                                                    recovery_keys,witness_keys,authority_keys,governance_keys))
                or len(historical_checkpoints)>MAX_ARCHIVES or len(rotation_keys)>MAX_ARCHIVES):
            raise ValueError("invalid rotation ledger configuration")
        ledger=dict(ledger)
        checkpoints,dk,rk,wk,ak,gk=map(dict,(historical_checkpoints,rotation_keys,recovery_keys,witness_keys,authority_keys,governance_keys))
        if (roster(rk)!=recovery_roster_pin or roster(wk)!=witness_roster_pin
                or roster(ak)!=authority_roster_pin or roster(gk)!=governance_roster_pin
                or set_pin(entries)!=expected_set_sha256
                or set_pin(previous_entries)!=expected_previous_set_sha256):
            raise ValueError("rotation anchors")
        names,public=set(),set()
        for keys in (rk,wk,ak,gk,ledger["custody_keys"],ledger["archive_keys"]):
            roster(keys)
            if names&set(keys) or public&set(keys.values()):
                raise ValueError("rotation ledger role reuse")
            names.update(keys)
            public.update(keys.values())
        expected=subject(federation_id=ledger["federation_id"],entries=entries,
            previous_entries=previous_entries,ledger_head=ledger["expected_head"],
            ledger_checkpoint_pin=ledger["expected_checkpoint_sha256"],
            recovery_roster_pin=recovery_roster_pin,witness_keys=wk,
            succession_sha256=expected_succession_sha256,
            current_recovery_roster_pin=expected_current_recovery_roster_sha256,
            authority_roster_pin=authority_roster_pin,governance_roster_pin=governance_roster_pin,
            authority_sha256=expected_authority_sha256,
            current_authority_roster_pin=expected_current_authority_roster_sha256)
        verify_envelope(_envelope(checkpoint_raw,8192),expected_checkpoint_sha256,wk,DOMAIN,expected)
        result=verify_ledger(db=db,**ledger)
        if type(result) is not tuple or result!=(True,LEDGER_PASS) or result[0] is not True:
            raise ValueError("current ledger refused")
        bindings,_=replay(**{k:ledger[k] for k in REPLAY_FIELDS})
        authorities=_authority_schedule(ledger=ledger,initial=ak,
            reserved=(rk,wk,ledger["custody_keys"],ledger["archive_keys"]),governance=gk,
            history=authority_history,expected_authority_sha256=expected_authority_sha256,
            minimum_authority_count=minimum_authority_count,
            trusted_authority_prefix_sha256=trusted_authority_prefix_sha256,
            expected_current_authority_roster_sha256=expected_current_authority_roster_sha256,
            rotations=rotations,minimum_succession_count=minimum_succession_count)
        schedule=_schedule(ledger=ledger,initial=rk,
            reserved=(wk,gk,ledger["custody_keys"],ledger["archive_keys"],
                      *(keys for _,keys in authorities)),
            rotations=rotations,expected_succession_sha256=expected_succession_sha256,
            minimum_succession_count=minimum_succession_count,
            trusted_succession_prefix_sha256=trusted_succession_prefix_sha256,
            expected_current_recovery_roster_sha256=expected_current_recovery_roster_sha256,
            authority_schedule=authorities,entries=entries,previous_entries=previous_entries,
            historical_checkpoints=checkpoints)
        objects=db.execute("SELECT type FROM main.sqlite_master WHERE name=?",(TABLE,)).fetchall()
        if objects not in ([],[("table",)]):
            raise ValueError("invalid rotation table")
        count=db.execute("SELECT count(*) FROM main."+TABLE).fetchone()[0] if objects else 0
        if count!=len(entries):
            return False,"ROTATION_LEDGER_COUNT_DIVERGENCE"
        if set(checkpoints)!={e[3] for e in entries}:
            raise ValueError("historical checkpoint set")
        nonces={(b["key_sha256"],_frame(_stored(db,pin)[1])[1]) for pin,b in bindings.items()}
        required=set()
        total=0
        for incident,package_pin,proof_pin,historical_pin in entries:
            row=_row(db,incident)
            if row is None or row[2:4]!=(package_pin,proof_pin):
                raise ValueError("rotation row divergence")
            key,nonce,_,_,raw,proof=row
            if type(raw) is not bytes or type(proof) is not bytes:
                raise ValueError("rotation bytes")
            total+=len(raw)+len(proof)
            if total>MAX_ARCHIVE_BYTES:
                raise ValueError("rotation ledger byte budget")
            if (key,nonce) in nonces:
                return False,"ROTATION_LEDGER_NONCE_REUSE"
            nonces.add((key,nonce))
            required.add(key)
            if key_pin(dk[key])!=key:
                raise ValueError("rotation key divergence")
            old,subset=_historical_ledger(ledger,checkpoints[historical_pin],historical_pin)
            # Verify each exact original prefix, including its original
            # checkpoint, active key and archive set, with v30.6.
            historical_keys=next(keys for effective,keys in reversed(schedule)
                                 if effective<=old["expected_count"])
            private=_private_db(db,subset)
            try:
                verified=_verified(private,ledger=old,incident_pin=incident,
                    new_package_raw=raw,new_package_pin=package_pin,new_key=dk[key],
                    recovery_keys=historical_keys,recovery_roster_pin=roster(historical_keys),
                    proof_raw=proof,proof_pin=proof_pin)
                if verified!=row:
                    raise ValueError("historical rotation divergence")
            finally:
                private.close()
        if set(dk)!=required:
            raise ValueError("rotation key set")
        return True,PASS
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_HISTORICAL_ROTATION_LEDGER"


def inspect(*,db,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_ROTATION_LEDGER_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db,**config)
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_HISTORICAL_ROTATION_LEDGER"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args,**kwargs):
    return False
