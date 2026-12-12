"""Read-only independently witnessed anchor ledger checkpoint candidate.

External roster and checkpoint pins, including minimum historical prefix,
must be trusted by the caller. Fixed rosters; no freshness or execution authority.
"""
import sqlite3
from visitcard_v266_anchor_ledger import _history, ERRORS, ZERO, MAX_RECORDS
from visitcard_v256_snapshot_admission import _pin
from visitcard_v260_anchor_registry import _valid
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v74_trusted_time import _digest

DOMAIN=b"PALACO-RIO-V268-ANCHOR-LEDGER-CHECKPOINT\x00"
SCOPE="RIO-VISITCARD-V26.8-ANCHOR-LEDGER-CHECKPOINT"

def subject(*,identity,head,transition_keys,checkpoint_keys):
    seq,count,pin,end,history=head
    if (not _pin(identity) or type(seq) is not int or not 1<=seq<=MAX_RECORDS
        or not _valid(count,pin) or count<seq or not _pin(end) or not _pin(history)
        or end==ZERO):
        raise ValueError("invalid ledger checkpoint head")
    tr=roster(transition_keys)
    cp=roster(checkpoint_keys)
    if set(transition_keys)&set(checkpoint_keys) or set(transition_keys.values())&set(checkpoint_keys.values()):
        raise ValueError("checkpoint witness reuse")
    return dict(version=1,scope=SCOPE,registry_identity=identity,sequence=seq,
        minimum_count=count,anchor_sha256=pin,end_sha256=end,history_sha256=history,
        transition_roster_sha256=tr,checkpoint_roster_sha256=cp,go13="HOLD")

def verify_in_transaction(*,db,identity,transition_keys,expected_transition_roster_sha256,
        checkpoint_keys,expected_checkpoint_roster_sha256,checkpoint,expected_checkpoint_sha256,
        minimum_sequence,trusted_prefix_sha256,trusted_end_sha256,reserved_names,reserved_public_keys):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"INVALID_LEDGER_CHECKPOINT_RUNTIME"
        if (not all(_pin(p) for p in (identity,expected_transition_roster_sha256,
                expected_checkpoint_roster_sha256,expected_checkpoint_sha256,
                trusted_prefix_sha256,trusted_end_sha256))
            or type(minimum_sequence) is not int or not 0<=minimum_sequence<=MAX_RECORDS):
            return False,"INVALID_LEDGER_CHECKPOINT"
        if (roster(transition_keys)!=expected_transition_roster_sha256
            or roster(checkpoint_keys)!=expected_checkpoint_roster_sha256):
            return False,"LEDGER_CHECKPOINT_ROSTER_DIVERGENCE"
        names=set(reserved_names)
        keys=set(reserved_public_keys)
        if any(type(n) is not str for n in names) or any(type(k) is not bytes or len(k)!=32 for k in keys):
            return False,"INVALID_LEDGER_CHECKPOINT_RESERVED_ROSTER"
        if (set(checkpoint_keys)&(names|set(transition_keys))
            or set(checkpoint_keys.values())&(keys|set(transition_keys.values()))):
            return False,"LEDGER_CHECKPOINT_WITNESS_REUSE"
        entries,head=_history(db,identity,transition_keys,expected_transition_roster_sha256)
        if len(entries)<minimum_sequence:
            return False,"LEDGER_CHECKPOINT_ROLLBACK"
        end=entries[minimum_sequence-1]["entry_pin"] if minimum_sequence else ZERO
        if _digest(entries[:minimum_sequence])!=trusted_prefix_sha256 or end!=trusted_end_sha256:
            return False,"LEDGER_CHECKPOINT_TRUSTED_PREFIX_DIVERGENCE"
        expected=subject(identity=identity,head=head,transition_keys=transition_keys,
            checkpoint_keys=checkpoint_keys)
        verify_envelope(checkpoint,expected_checkpoint_sha256,checkpoint_keys,DOMAIN,expected)
        return True,"VERIFIED_INDEPENDENT_ANCHOR_LEDGER_CHECKPOINT_HOLD"
    except ERRORS:
        return False,"INVALID_LEDGER_CHECKPOINT"

def inspect(*,db,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_LEDGER_CHECKPOINT_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db,**config)
    except ERRORS:
        return False,"INVALID_LEDGER_CHECKPOINT"
    finally:
        if db.in_transaction:
            db.rollback()

def execution_permitted(*args,**kwargs):
    return False
