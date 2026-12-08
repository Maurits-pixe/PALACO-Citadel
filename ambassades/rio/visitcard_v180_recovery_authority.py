"""Read-only recovery decision verification; never grants execution authority.

Expected pins and public keys must originate from independently trusted custody.
This verifier does not issue recovery decisions or persist quarantine state.
"""
import sqlite3
from cryptography.exceptions import InvalidSignature
from visitcard_v126_consumption_highwater import _hex, _verify_in_transaction as verify_highwater
from visitcard_v171_external_activation_state import verify_in_transaction as verify_state
from visitcard_v173_state_transition import verify_transition, verify_envelope, roster
from visitcard_v74_trusted_time import _digest

DOMAIN=b"PALACO-RIO-V180-RECOVERY-AUTHORITY\x00"
SCOPE="RIO-VISITCARD-V18.0-RECOVERY-DECISION"

def subject(*,identity,marker_pin,state_pin,activation_pin,checkpoint_pin,
        highwater_pin,transition_pin,incident_pin,count,recovery_keys):
    pins=(identity,marker_pin,state_pin,activation_pin,checkpoint_pin,
          highwater_pin,transition_pin,incident_pin)
    if not all(_hex(v) for v in pins) or type(count) is not int or not 1<=count<4096:
        raise ValueError("invalid recovery subject")
    return dict(version=1,scope=SCOPE,registry_identity=identity,
        marker_sha256=marker_pin,state_sha256=state_pin,
        activation_sha256=activation_pin,checkpoint_sha256=checkpoint_pin,
        highwater_sha256=highwater_pin,transition_sha256=transition_pin,
        incident_sha256=incident_pin,consumed_count=count,
        recovery_roster_sha256=roster(recovery_keys),
        decision="RECONCILED_INFORMATIONAL_ONLY",go13="HOLD")

def verify_recovery_in_transaction(*,db,identity,marker_pin,incident_pin,
        highwater_config,state_config,activation_config,checkpoint_config,
        transition_config,recovery,expected_recovery_sha256,recovery_keys):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"RECOVERY_RUNTIME_INVALID"
        for config,fields in (
            (highwater_config,{"history","previous_history","pinned_previous_sha256","pinned_checkpoint_sha256","checkpoint","witness_keys"}),
            (state_config,{"external_state","expected_state_sha256","state_keys"}),
            (activation_config,{"activation","expected_activation_sha256","activation_keys"}),
            (checkpoint_config,{"start","history","previous_history","pinned_previous_checkpoint_sha256","checkpoint","pinned_checkpoint_sha256","witness_keys"}),
            (transition_config,{"previous","expected_previous_sha256","transition","expected_transition_sha256","transition_keys"})):
            if type(config) is not dict or set(config)!=fields:
                return False,"RECOVERY_CONFIGURATION_INVALID"
        count=len(highwater_config["history"])
        expected=subject(identity=identity,marker_pin=marker_pin,
            state_pin=state_config["expected_state_sha256"],
            activation_pin=activation_config["expected_activation_sha256"],
            checkpoint_pin=checkpoint_config["pinned_checkpoint_sha256"],
            highwater_pin=highwater_config["pinned_checkpoint_sha256"],
            transition_pin=transition_config["expected_transition_sha256"],
            incident_pin=incident_pin,count=count,recovery_keys=recovery_keys)
        names=set(recovery_keys)
        keys=set(recovery_keys.values())
        for group in (highwater_config["witness_keys"],state_config["state_keys"],
                      activation_config["activation_keys"],checkpoint_config["witness_keys"],
                      transition_config["transition_keys"]):
            roster(group)
            if names&set(group) or keys&set(group.values()):
                return False,"RECOVERY_WITNESS_REUSE"
            names.update(group)
            keys.update(group.values())
        verify_envelope(recovery,expected_recovery_sha256,recovery_keys,DOMAIN,expected)
        result=verify_highwater(db=db,identity=identity,**highwater_config)
        if result!=(True,"VERIFIED_CONSUMPTION_HIGHWATER_INFORMATIONAL_HOLD"):
            return False,"RECOVERY_"+result[1]
        result=verify_state(db=db,identity=identity,marker_pin=marker_pin,
            highwater_pin=highwater_config["pinned_checkpoint_sha256"],count=count,
            activation_config=activation_config,checkpoint_config=checkpoint_config,
            **state_config)
        if result!=(True,"VERIFIED_EXTERNAL_ACTIVE_STATE_HOLD"):
            return False,"RECOVERY_ACTIVE_STATE_REQUIRED"
        result=verify_transition(current=state_config["external_state"],
            expected_current_sha256=state_config["expected_state_sha256"],
            state_keys=state_config["state_keys"],**transition_config)
        if result!=(True,"VERIFIED_MONOTONIC_STATE_TRANSITION_HOLD"):
            return False,"RECOVERY_"+result[1]
        # Check that every covered evidence row belongs to the exact signed
        # consumption history, not merely a database with matching counts.
        for row in checkpoint_config["history"]:
            item=highwater_config["history"][row["sequence"]-1]
            if item!={k:row[k] for k in ("sequence","challenge","receipt_sha256")}:
                return False,"RECOVERY_HISTORY_CROSS_BINDING_DIVERGENCE"
        return True,"VERIFIED_RECOVERY_DECISION_INFORMATIONAL_HOLD"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,RuntimeError,InvalidSignature):
        return False,"INVALID_RECOVERY_DECISION"

def verify_recovery(*,db,**config):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"RECOVERY_RUNTIME_INVALID"
        db.execute("BEGIN")
        try:
            return verify_recovery_in_transaction(db=db,**config)
        finally:
            if db.in_transaction:
                db.rollback()
    except sqlite3.Error:
        return False,"INVALID_RECOVERY_DECISION"

def execution_permitted(*args,**kwargs):
    return False
