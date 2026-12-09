"""Draft v15.1: bind supplied runtime evidence to signed source and Git objects."""
import sqlite3
from visitcard_v245_registry_publication_custody import verify_in_transaction as verify_registry_publication_custody
from visitcard_v241_registry_checkpoint_publication import verify_in_transaction as verify_registry_checkpoint_publication
from visitcard_v237_rotated_publication_registry_checkpoint import verify_in_transaction as verify_publication_registry_checkpoint
from visitcard_v235_publication_registry_succession import decoded as decode_publication_registry_roster
import visitcard_v228_publication_custody_registry as publication_registry
from visitcard_v224_publication_custody import verify_in_transaction as verify_publication_custody
from visitcard_v220_checkpoint_publication import verify_in_transaction as verify_checkpoint_publication
import visitcard_v204_external_custody_registry as custody_registry
from visitcard_v215_rotated_custody_checkpoint import verify_in_transaction as verify_custody_checkpoint
from visitcard_v213_checkpoint_succession import decoded as decode_checkpoint_roster
from visitcard_v200_external_custody import verify_in_transaction as verify_external_custody
from visitcard_v196_succession_publication import verify_in_transaction as verify_succession_publication
from visitcard_v192_rotated_quarantine_checkpoint import verify_in_transaction as verify_quarantine_checkpoint
from visitcard_v190_quarantine_succession import decoded as decode_quarantine_roster
from visitcard_v182_recovery_quarantine import _read as read_recovery_quarantine
from visitcard_v126_consumption_highwater import _hex
from visitcard_v173_state_transition import verify_transition
from visitcard_v171_external_activation_state import verify_in_transaction as verify_external_state
from visitcard_v163_evidence_journal import append_in_transaction as append_evidence
from visitcard_v154_evidence_identity import evidence_identity
from visitcard_v156_evidence_custody import capture,materialize
from visitcard_v161_replay_custody import replay_input,replay_parameters_from_snapshot,global_identity
from visitcard_v151_source_binding import verify_source_binding
from visitcard_v142_runtime_attestation import verify_runtime
from visitcard_v139_admission_marker import _validate, _schema
from cryptography.exceptions import InvalidSignature
from visitcard_v136_publication_admission import verify_admission_in_transaction
from visitcard_v130_publication_outbox import enqueue_in_transaction
from visitcard_v74_trusted_time import _digest
from visitcard_v119_incident_registry import _read,_verify
from visitcard_v118_quarantine_gate import verify_quarantine_replay
from visitcard_v122_generation_receipt import subject,verify_generation_receipt

def _marker_ok(db,identity,config):
    if (not db.in_transaction or type(config) is not dict
        or set(config)!={"marker","keys","pin"}):
        return False
    expected=_validate(identity,config["marker"],config["keys"],config["pin"])
    if not _schema(db,identity):
        return False
    return db.execute("SELECT singleton,identity,marker_sha256,marker_json FROM main.rio_v136_admission_required LIMIT 2").fetchall()==[expected]

MAX_ADMISSION_MANIFEST_BYTES=8*1024*1024

def _runtime_ok(identity,marker,config):
    if (type(config) is not dict or set(config)!={"runtime_version","release_sha256",
        "files","minimum_version","expected_release_sha256","attestation",
        "pinned_attestation_sha256","witness_keys"}):
        return False,"RUNTIME_CONFIGURATION_INVALID"
    files=config["files"]
    if (type(files) is not dict or len(files)!=6
        or any(type(v) is not bytes for v in files.values())):
        return False,"RUNTIME_MANIFEST_INVALID"
    if sum(map(len,files.values()))>MAX_ADMISSION_MANIFEST_BYTES:
        return False,"RUNTIME_ADMISSION_BUDGET_EXCEEDED"
    return verify_runtime(identity=identity,marker_pin=marker["pin"],**config)

def _quarantine_ok(db,identity,pin,marker_pin,config,publication_config,custody_config,registry_config,checkpoint_config,checkpoint_publication_config,publication_custody_config,publication_registry_config,publication_registry_checkpoint_config,registry_checkpoint_publication_config,registry_publication_custody_config):
    if not db.in_transaction or not _hex(pin):
        return False,"RECOVERY_QUARANTINE_ANCHOR_REQUIRED"
    history=read_recovery_quarantine(db,identity)
    if _digest(history)!=pin:
        return False,"RECOVERY_QUARANTINE_HISTORY_DIVERGENCE"
    if history:
        return False,"RECOVERY_QUARANTINE_ACTIVE"
    if type(config) is not dict or set(config)!={"history","previous_history","checkpoint",
        "expected_checkpoint_sha256","previous_checkpoint","expected_previous_sha256","succession_config","previous_generation"}:
        return False,"SIGNED_QUARANTINE_CHECKPOINT_REQUIRED"
    result=verify_quarantine_checkpoint(db=db,identity=identity,marker_pin=marker_pin,**config)
    if result!=(True,"VERIFIED_ROTATED_EMPTY_QUARANTINE_HOLD"):
        return False,"SIGNED_QUARANTINE_CHECKPOINT_INVALID"
    if type(publication_config) is not dict or set(publication_config)!={"receipts",
        "expected_receipts_sha256","previous_receipts","expected_previous_receipts_sha256",
        "publication_keys","expected_publication_roster_sha256"}:
        return False,"SUCCESSION_PUBLICATION_REQUIRED"
    result=verify_succession_publication(db=db,identity=identity,marker_pin=marker_pin,
        checkpoint_config=config,**publication_config)
    if result!=(True,"VERIFIED_SUCCESSION_PUBLICATION_INFORMATIONAL_HOLD"):
        return result
    if type(custody_config) is not dict or set(custody_config)!={"observer_a","observer_b",
        "expected_a_sha256","expected_b_sha256","keys_a","keys_b",
        "expected_roster_a_sha256","expected_roster_b_sha256"}:
        return False,"EXTERNAL_CUSTODY_REQUIRED"
    result=verify_external_custody(db=db,identity=identity,marker_pin=marker_pin,
        publication_config=dict(checkpoint_config=config,**publication_config),**custody_config)
    if result!=(True,"VERIFIED_DUAL_EXTERNAL_CUSTODY_INFORMATIONAL_HOLD"):
        return result
    if type(registry_config) is not dict or set(registry_config)!={"expected_history_sha256","expected_end_sha256"}:
        return False,"CUSTODY_REGISTRY_ANCHOR_REQUIRED"
    history=custody_registry.read_history(db,identity)
    if not custody_registry.anchored(history,registry_config["expected_history_sha256"],
            registry_config["expected_end_sha256"]):
        return False,"CUSTODY_REGISTRY_HISTORY_DIVERGENCE"
    if not history:
        return False,"CUSTODY_REGISTRY_CURRENT_ENTRY_REQUIRED"
    item=custody_registry.entry_subject(identity=identity,marker_pin=marker_pin,
        publication_config=dict(checkpoint_config=config,**publication_config),
        expected_a_sha256=custody_config["expected_a_sha256"],
        expected_b_sha256=custody_config["expected_b_sha256"],
        previous_entry_sha256=history[-1]["previous_sha256"])
    if item!=history[-1]:
        return False,"CUSTODY_REGISTRY_CURRENT_ENTRY_DIVERGENCE"
    if type(checkpoint_config) is not dict or set(checkpoint_config)!={"checkpoints","expected_checkpoint_sha256",
        "trusted_checkpoint_sha256","minimum_count","succession_config"}:
        return False,"CUSTODY_CHECKPOINT_REQUIRED"
    groups=[config["succession_config"]["initial_keys"]]+[
        decode_quarantine_roster(event["incoming"]["payload"]["new_roster"])
        for event in config["succession_config"]["history"]]
    groups.extend((publication_config["publication_keys"],custody_config["keys_a"],custody_config["keys_b"]))
    result=verify_custody_checkpoint(db=db,identity=identity,marker_pin=marker_pin,
        reserved_names={name for group in groups for name in group},
        reserved_public_keys={key for group in groups for key in group.values()},
        **registry_config,**checkpoint_config)
    if result!=(True,"VERIFIED_ROTATED_CUSTODY_CHECKPOINT_CHAIN_HOLD"):
        return result
    if type(checkpoint_publication_config) is not dict or set(checkpoint_publication_config)!={
        "receipts","expected_receipts_sha256","trusted_receipt_sha256","minimum_count",
        "publication_keys","expected_publication_roster_sha256"}:
        return False,"CHECKPOINT_PUBLICATION_REQUIRED"
    result=verify_checkpoint_publication(db=db,identity=identity,marker_pin=marker_pin,
        checkpoint_config=dict(registry_config,**checkpoint_config),
        reserved_names={name for group in groups for name in group},
        reserved_public_keys={key for group in groups for key in group.values()},
        **checkpoint_publication_config)
    if result!=(True,"VERIFIED_CHECKPOINT_PUBLICATION_INFORMATIONAL_HOLD"):
        return result
    if type(publication_custody_config) is not dict or set(publication_custody_config)!={
        "observer_a","observer_b","expected_a_sha256","expected_b_sha256","keys_a","keys_b",
        "expected_roster_a_sha256","expected_roster_b_sha256"}:
        return False,"PUBLICATION_CUSTODY_REQUIRED"
    result=verify_publication_custody(db=db,identity=identity,marker_pin=marker_pin,
        publication_config=dict(checkpoint_config=dict(registry_config,**checkpoint_config),
            **checkpoint_publication_config),
        reserved_names={name for group in groups for name in group},
        reserved_public_keys={key for group in groups for key in group.values()},
        **publication_custody_config)
    if result!=(True,"VERIFIED_DUAL_PUBLICATION_CUSTODY_INFORMATIONAL_HOLD"):
        return result
    if type(publication_registry_config) is not dict or set(publication_registry_config)!={
        "expected_history_sha256","expected_end_sha256"}:
        return False,"PUBLICATION_CUSTODY_REGISTRY_ANCHOR_REQUIRED"
    records=publication_registry.read_history(db,identity)
    if not publication_registry.anchored(records,publication_registry_config["expected_history_sha256"],
            publication_registry_config["expected_end_sha256"]):
        return False,"PUBLICATION_CUSTODY_REGISTRY_HISTORY_DIVERGENCE"
    if not records:
        return False,"PUBLICATION_CUSTODY_REGISTRY_CURRENT_ENTRY_REQUIRED"
    item=publication_registry.entry_subject(identity=identity,marker_pin=marker_pin,
        publication_config=dict(checkpoint_config=dict(registry_config,**checkpoint_config),
            **checkpoint_publication_config),
        expected_a_sha256=publication_custody_config["expected_a_sha256"],
        expected_b_sha256=publication_custody_config["expected_b_sha256"],
        previous_entry_sha256=records[-1]["previous_sha256"])
    if item!=records[-1]:
        return False,"PUBLICATION_CUSTODY_REGISTRY_CURRENT_ENTRY_DIVERGENCE"
    if type(publication_registry_checkpoint_config) is not dict or set(publication_registry_checkpoint_config)!={
        "checkpoints","expected_checkpoint_sha256","trusted_checkpoint_sha256","minimum_count","succession_config"}:
        return False,"PUBLICATION_REGISTRY_CHECKPOINT_REQUIRED"
    succession=checkpoint_config["succession_config"]
    groups.extend([succession["initial_keys"]]+[
        decode_checkpoint_roster(event["incoming"]["payload"]["new_roster"])
        for event in succession["history"]])
    groups.extend((checkpoint_publication_config["publication_keys"],
        publication_custody_config["keys_a"],publication_custody_config["keys_b"]))
    result=verify_publication_registry_checkpoint(db=db,identity=identity,marker_pin=marker_pin,
        reserved_names={name for group in groups for name in group},
        reserved_public_keys={key for group in groups for key in group.values()},
        **publication_registry_config,**publication_registry_checkpoint_config)
    if result!=(True,"VERIFIED_ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_CHAIN_HOLD"):
        return result
    if type(registry_checkpoint_publication_config) is not dict or set(registry_checkpoint_publication_config)!={
        "receipts","expected_receipts_sha256","trusted_receipt_sha256","minimum_count",
        "publication_keys","expected_publication_roster_sha256"}:
        return False,"REGISTRY_CHECKPOINT_PUBLICATION_REQUIRED"
    result=verify_registry_checkpoint_publication(db=db,identity=identity,marker_pin=marker_pin,
        reserved_names={name for group in groups for name in group},
        reserved_public_keys={key for group in groups for key in group.values()},
        checkpoint_config=dict(publication_registry_config,**publication_registry_checkpoint_config),
        **registry_checkpoint_publication_config)
    if result!=(True,"VERIFIED_REGISTRY_CHECKPOINT_PUBLICATION_INFORMATIONAL_HOLD"):
        return result
    if type(registry_publication_custody_config) is not dict or set(registry_publication_custody_config)!={
        "observer_a","observer_b","expected_a_sha256","expected_b_sha256","keys_a","keys_b",
        "expected_roster_a_sha256","expected_roster_b_sha256"}:
        return False,"REGISTRY_PUBLICATION_CUSTODY_REQUIRED"
    result=verify_registry_publication_custody(db=db,identity=identity,marker_pin=marker_pin,
        reserved_names={name for group in groups for name in group},
        reserved_public_keys={key for group in groups for key in group.values()},
        publication_config=dict(checkpoint_config=dict(publication_registry_config,
            **publication_registry_checkpoint_config),**registry_checkpoint_publication_config),
        **registry_publication_custody_config)
    if result!=(True,"VERIFIED_DUAL_REGISTRY_PUBLICATION_CUSTODY_INFORMATIONAL_HOLD"):
        return result
    return True,"VERIFIED_EMPTY_RECOVERY_QUARANTINE_HOLD"

def verify_source_admitted_publication(*,db,replay_parameters,previous_ledger,
        pinned_previous_sha256,pinned_ledger_sha256,custody_keys,custody_signatures,
        registry_identity,generation,challenge,receipt,expected_subject_sha256,
        receipt_keys,highwater,publication_admission,admission_marker,runtime_attestation,source_evidence,evidence_checkpoint=None,activation_config=None,external_state_config=None,transition_config=None,quarantine_history_sha256=None,quarantine_checkpoint_config=None,succession_publication_config=None,external_custody_config=None,custody_registry_config=None,custody_checkpoint_config=None,checkpoint_publication_config=None,publication_custody_config=None,publication_registry_config=None,publication_registry_checkpoint_config=None,registry_checkpoint_publication_config=None,registry_publication_custody_config=None):
    try:
        if type(db) is not sqlite3.Connection or db.in_transaction:
            return False,"INVALID_CONSUMPTION_RUNTIME"
        db.execute("BEGIN IMMEDIATE")
        try:
            if type(external_state_config) is not dict or set(external_state_config)!={"external_state","expected_state_sha256","state_keys"}:
                return False,"EXTERNAL_ACTIVATION_STATE_REQUIRED"
            if not _hex(quarantine_history_sha256):
                return False,"RECOVERY_QUARANTINE_ANCHOR_REQUIRED"
            quarantine_result=_quarantine_ok(db,registry_identity,quarantine_history_sha256,admission_marker['pin'],quarantine_checkpoint_config,succession_publication_config,external_custody_config,custody_registry_config,custody_checkpoint_config,checkpoint_publication_config,publication_custody_config,publication_registry_config,publication_registry_checkpoint_config,registry_checkpoint_publication_config,registry_publication_custody_config)
            if not quarantine_result[0]:
                return quarantine_result
            checkpoint_original=evidence_checkpoint
            activation_original=activation_config
            state_original=external_state_config
            transition_original=transition_config
            original=dict(marker=admission_marker,runtime=runtime_attestation,source=source_evidence)
            transaction_original=dict(marker=dict(receipt=receipt,receipt_keys=receipt_keys,
                expected_subject_sha256=expected_subject_sha256),
                runtime=highwater,source=publication_admission)
            replay_original_args=dict(replay_parameters=replay_parameters,
                previous_ledger=previous_ledger,custody_keys=custody_keys,
                custody_signatures=custody_signatures,
                pinned_previous_sha256=pinned_previous_sha256,pinned_ledger_sha256=pinned_ledger_sha256)
            if evidence_checkpoint is not None:
                transaction_original['marker']['evidence_checkpoint']=checkpoint_original
            if activation_config is not None:
                transaction_original['marker']['activation_config']=activation_original
            transaction_original["marker"]["external_state_config"]=state_original
            transaction_original["marker"]["transition_config"]=transition_original
            transaction_original["marker"]["quarantine_history_sha256"]=quarantine_history_sha256
            transaction_original["marker"]["quarantine_checkpoint_config"]=quarantine_checkpoint_config
            transaction_original["marker"]["succession_publication_config"]=succession_publication_config
            transaction_original["marker"]["external_custody_config"]=external_custody_config
            transaction_original["marker"]["custody_registry_config"]=custody_registry_config
            transaction_original["marker"]["custody_checkpoint_config"]=custody_checkpoint_config
            transaction_original["marker"]["checkpoint_publication_config"]=checkpoint_publication_config
            transaction_original["marker"]["publication_custody_config"]=publication_custody_config
            transaction_original["marker"]["publication_registry_config"]=publication_registry_config
            transaction_original["marker"]["publication_registry_checkpoint_config"]=publication_registry_checkpoint_config
            transaction_original["marker"]["registry_checkpoint_publication_config"]=registry_checkpoint_publication_config
            transaction_original["marker"]["registry_publication_custody_config"]=registry_publication_custody_config
            replay_original=replay_input(**replay_original_args)
            global_pin=global_identity(original,transaction_original,replay_original)
            frozen,initial_evidence=capture(**original)
            working=materialize(frozen)
            admission_marker=working["marker"]
            runtime_attestation=working["runtime"]
            source_evidence=working["source"]
            transaction_frozen,transaction_pin=capture(**transaction_original)
            transaction_working=materialize(transaction_frozen)
            receipt=transaction_working["marker"]["receipt"]
            receipt_keys=transaction_working["marker"]["receipt_keys"]
            highwater=transaction_working["runtime"]
            publication_admission=transaction_working["source"]
            external_state_config=transaction_working["marker"]["external_state_config"]
            transition_config=transaction_working["marker"]["transition_config"]
            quarantine_checkpoint_config=transaction_working["marker"]["quarantine_checkpoint_config"]
            succession_publication_config=transaction_working["marker"]["succession_publication_config"]
            external_custody_config=transaction_working["marker"]["external_custody_config"]
            custody_registry_config=transaction_working["marker"]["custody_registry_config"]
            custody_checkpoint_config=transaction_working["marker"]["custody_checkpoint_config"]
            checkpoint_publication_config=transaction_working["marker"]["checkpoint_publication_config"]
            publication_custody_config=transaction_working["marker"]["publication_custody_config"]
            publication_registry_config=transaction_working["marker"]["publication_registry_config"]
            publication_registry_checkpoint_config=transaction_working["marker"]["publication_registry_checkpoint_config"]
            registry_checkpoint_publication_config=transaction_working["marker"]["registry_checkpoint_publication_config"]
            registry_publication_custody_config=transaction_working["marker"]["registry_publication_custody_config"]
            activation_config=transaction_working["marker"].get("activation_config")
            evidence_checkpoint=transaction_working["marker"].get("evidence_checkpoint")
            replay_frozen,replay_pin=capture(**replay_original)
            replay_working=materialize(replay_frozen)
            replay_parameters=replay_parameters_from_snapshot(replay_working)
            previous_ledger=replay_working["runtime"]["previous_ledger"]
            custody_keys=replay_working["source"]["keys"]
            custody_signatures=replay_working["source"]["signatures"]
            if global_identity(working,transaction_working,replay_working)!=global_pin:
                return False,"GLOBAL_EVIDENCE_CAPTURE_DIVERGENCE"
            if not _marker_ok(db,registry_identity,admission_marker):
                return False,"MANDATORY_ADMISSION_MARKER_INVALID"
            runtime_result=_runtime_ok(registry_identity,admission_marker,runtime_attestation)
            if runtime_result!=(True,"VERIFIED_RUNTIME_SNAPSHOT_INFORMATIONAL_HOLD"):
                return runtime_result
            source_result=verify_source_binding(identity=registry_identity,
                marker_pin=admission_marker["pin"],runtime=runtime_attestation,
                evidence=source_evidence)
            if source_result!=(True,"VERIFIED_SOURCE_RUNTIME_BINDING_HOLD"):
                return source_result
            replay_current=replay_input(replay_parameters=replay_parameters,
                previous_ledger=previous_ledger,custody_keys=custody_keys,
                custody_signatures=custody_signatures,
                pinned_previous_sha256=pinned_previous_sha256,pinned_ledger_sha256=pinned_ledger_sha256)
            if (evidence_identity(**replay_input(**replay_original_args))!=replay_pin
                or evidence_identity(**replay_current)!=replay_pin):
                return False,"HISTORICAL_REPLAY_EVIDENCE_DIVERGENCE"
            transaction_current=dict(marker=dict(receipt=receipt,receipt_keys=receipt_keys,
                expected_subject_sha256=expected_subject_sha256),runtime=highwater,source=publication_admission)
            if evidence_checkpoint is not None:
                transaction_current["marker"]["evidence_checkpoint"]=evidence_checkpoint
            if activation_config is not None:
                transaction_current["marker"]["activation_config"]=activation_config
            transaction_current["marker"]["external_state_config"]=external_state_config
            transaction_current["marker"]["transition_config"]=transition_config
            transaction_current["marker"]["quarantine_history_sha256"]=quarantine_history_sha256
            transaction_current["marker"]["quarantine_checkpoint_config"]=quarantine_checkpoint_config
            transaction_current["marker"]["succession_publication_config"]=succession_publication_config
            transaction_current["marker"]["external_custody_config"]=external_custody_config
            transaction_current["marker"]["custody_registry_config"]=custody_registry_config
            transaction_current["marker"]["custody_checkpoint_config"]=custody_checkpoint_config
            transaction_current["marker"]["checkpoint_publication_config"]=checkpoint_publication_config
            transaction_current["marker"]["publication_custody_config"]=publication_custody_config
            transaction_current["marker"]["publication_registry_config"]=publication_registry_config
            transaction_current["marker"]["publication_registry_checkpoint_config"]=publication_registry_checkpoint_config
            transaction_current["marker"]["registry_checkpoint_publication_config"]=registry_checkpoint_publication_config
            transaction_current["marker"]["registry_publication_custody_config"]=registry_publication_custody_config
            if (evidence_identity(**transaction_original)!=transaction_pin
                or evidence_identity(**transaction_current)!=transaction_pin):
                return False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"
            if evidence_identity(marker=admission_marker,runtime=runtime_attestation,
                    source=source_evidence)!=initial_evidence:
                return False,"CONSTITUTIONAL_EVIDENCE_IDENTITY_DIVERGENCE"
            if evidence_identity(**original)!=initial_evidence:
                # Preserve specific cryptographic rejection reasons for invalid
                # external replacements, without using them for any write.
                if not _marker_ok(db,registry_identity,original["marker"]):
                    return False,"MANDATORY_ADMISSION_MARKER_INVALID"
                changed=_runtime_ok(registry_identity,original["marker"],original["runtime"])
                if changed!=(True,"VERIFIED_RUNTIME_SNAPSHOT_INFORMATIONAL_HOLD"):
                    return changed
                changed=verify_source_binding(identity=registry_identity,
                    marker_pin=original["marker"]["pin"],runtime=original["runtime"],
                    evidence=original["source"])
                if changed!=(True,"VERIFIED_SOURCE_RUNTIME_BINDING_HOLD"):
                    return changed
                return False,"CONSTITUTIONAL_EVIDENCE_IDENTITY_DIVERGENCE"
            if db.execute("SELECT singleton,identity FROM rio_v124_identity").fetchall()!=[(1,registry_identity)]:
                return False,"REGISTRY_IDENTITY_MISMATCH"
            from visitcard_v126_consumption_highwater import _verify_in_transaction, MAX_RECORDS, validate_history
            if type(highwater) is not dict or set(highwater)!={"history","previous_history",
                "pinned_previous_sha256","pinned_checkpoint_sha256","checkpoint","witness_keys"}:
                return False,"HIGHWATER_CONFIGURATION_INVALID"
            result=_verify_in_transaction(db=db,identity=registry_identity,**highwater)
            if result!=(True,"VERIFIED_CONSUMPTION_HIGHWATER_INFORMATIONAL_HOLD"):
                return False,result[1]
            result=verify_admission_in_transaction(db=db,identity=registry_identity,
                highwater=highwater,admission=publication_admission)
            if result!=(True,"PUBLICATION_ADMISSION_VERIFIED_HOLD"):
                return result
            state_result=verify_external_state(db=db,identity=registry_identity,
                marker_pin=admission_marker["pin"],highwater_pin=highwater["pinned_checkpoint_sha256"],
                count=len(highwater["history"]),activation_config=activation_config,
                checkpoint_config=evidence_checkpoint,**external_state_config)
            if state_result not in ((True,"VERIFIED_EXPLICIT_BOOTSTRAP_HOLD"),(True,"VERIFIED_EXTERNAL_ACTIVE_STATE_HOLD")):
                return state_result
            if state_result[1]=="VERIFIED_EXPLICIT_BOOTSTRAP_HOLD":
                if transition_config is not None:
                    return False,"BOOTSTRAP_TRANSITION_CONFIGURATION_CONFLICT"
            else:
                if type(transition_config) is not dict or set(transition_config)!={"previous","expected_previous_sha256","transition","expected_transition_sha256","transition_keys"}:
                    return False,"MONOTONIC_STATE_TRANSITION_REQUIRED"
                transition_result=verify_transition(
                    current=external_state_config["external_state"],
                    expected_current_sha256=external_state_config["expected_state_sha256"],
                    state_keys=external_state_config["state_keys"],**transition_config)
                if transition_result!=(True,"VERIFIED_MONOTONIC_STATE_TRANSITION_HOLD"):
                    return transition_result

            history=highwater["history"]
            if len(history)>=MAX_RECORDS:
                return False,"HIGHWATER_CAPACITY_EXHAUSTED"
            ledger=_read(db)
            verdict=_verify(ledger,previous_ledger,pinned_previous_sha256,
                pinned_ledger_sha256,replay_parameters["snapshot_succession"])
            if verdict!=(True,"VERIFIED_EMPTY_SNAPSHOT_CONFLICT_LEDGER_HOLD"):
                return False,"CONSUMPTION_"+verdict[1]
            expected=subject(registry_identity=registry_identity,
                ledger_sha256=pinned_ledger_sha256,
                checkpoint_history_sha256=replay_parameters["pinned_history_sha256"],
                roster_history_sha256=replay_parameters["snapshot_succession"]["pinned_history_sha256"],
                generation=generation,challenge=challenge)
            if db.execute("SELECT 1 FROM rio_v124_consumed WHERE challenge=?",(challenge,)).fetchone():
                return False,"CHALLENGE_ALREADY_CONSUMED"
            result=verify_generation_receipt(receipt=receipt,expected_subject=expected,
                expected_subject_sha256=expected_subject_sha256,witness_keys=receipt_keys)
            if not result[0]:
                return result
            reserved_names=set(custody_keys)
            reserved_keys={k.hex() for k in custody_keys.values()}
            for lineage in (replay_parameters["succession"],replay_parameters["snapshot_succession"]):
                for roster in [lineage["initial_roster"]]+[e["payload"]["new_roster"] for e in lineage["history"]]:
                    reserved_names.update(roster)
                    reserved_keys.update(roster.values())
            if set(receipt_keys)&reserved_names or {k.hex() for k in receipt_keys.values()}&reserved_keys:
                return False,"RECEIPT_WITNESS_REUSE"
            hwkeys=highwater["witness_keys"]
            reserved_names.update(receipt_keys)
            reserved_keys.update(k.hex() for k in receipt_keys.values())
            if set(hwkeys)&reserved_names or {k.hex() for k in hwkeys.values()}&reserved_keys:
                return False,"HIGHWATER_WITNESS_REUSE"
            for roster in (hwkeys,publication_admission["ack_keys"]):
                reserved_names.update(roster)
                reserved_keys.update(k.hex() for k in roster.values())
            marker_keys=admission_marker["keys"]
            if set(marker_keys)&reserved_names or {k.hex() for k in marker_keys.values()}&reserved_keys:
                return False,"MARKER_WITNESS_REUSE"
            reserved_names.update(marker_keys)
            reserved_keys.update(k.hex() for k in marker_keys.values())
            runtime_keys=runtime_attestation["witness_keys"]
            if set(runtime_keys)&reserved_names or {k.hex() for k in runtime_keys.values()}&reserved_keys:
                return False,"RUNTIME_WITNESS_REUSE"
            reserved_names.update(runtime_keys)
            reserved_keys.update(k.hex() for k in runtime_keys.values())
            source_keys=source_evidence["witness_keys"]
            if set(source_keys)&reserved_names or {k.hex() for k in source_keys.values()}&reserved_keys:
                return False,"SOURCE_WITNESS_REUSE"
            if evidence_checkpoint is not None:
                reserved_names.update(source_keys)
                reserved_keys.update(k.hex() for k in source_keys.values())
                cp_keys=evidence_checkpoint["witness_keys"]
                if set(cp_keys)&reserved_names or {k.hex() for k in cp_keys.values()}&reserved_keys:
                    return False,"EVIDENCE_CHECKPOINT_WITNESS_REUSE"
                reserved_names.update(cp_keys)
                reserved_keys.update(k.hex() for k in cp_keys.values())
                activation_keys=activation_config["activation_keys"]
                if set(activation_keys)&reserved_names or {k.hex() for k in activation_keys.values()}&reserved_keys:
                    return False,"ACTIVATION_WITNESS_REUSE"
            reserved_names.update(source_keys)
            reserved_keys.update(k.hex() for k in source_keys.values())
            if evidence_checkpoint is not None:
                for roster in (cp_keys,activation_keys):
                    reserved_names.update(roster)
                    reserved_keys.update(k.hex() for k in roster.values())
            state_keys=external_state_config["state_keys"]
            if set(state_keys)&reserved_names or {k.hex() for k in state_keys.values()}&reserved_keys:
                return False,"EXTERNAL_STATE_WITNESS_REUSE"
            if transition_config is not None:
                reserved_names.update(state_keys)
                reserved_keys.update(k.hex() for k in state_keys.values())
                transition_keys=transition_config["transition_keys"]
                if set(transition_keys)&reserved_names or {k.hex() for k in transition_keys.values()}&reserved_keys:
                    return False,"STATE_TRANSITION_WITNESS_REUSE"
            reserved_names.update(state_keys)
            reserved_keys.update(k.hex() for k in state_keys.values())
            if transition_config is not None:
                reserved_names.update(transition_keys)
                reserved_keys.update(k.hex() for k in transition_keys.values())
            succession=quarantine_checkpoint_config["succession_config"]
            quarantine_rosters=[succession["initial_keys"]]+[
                decode_quarantine_roster(event["incoming"]["payload"]["new_roster"])
                for event in succession["history"]]
            for quarantine_keys in quarantine_rosters:
                if set(quarantine_keys)&reserved_names or {k.hex() for k in quarantine_keys.values()}&reserved_keys:
                    return False,"QUARANTINE_CHECKPOINT_WITNESS_REUSE"
            publication_keys=succession_publication_config["publication_keys"]
            if set(publication_keys)&reserved_names or {k.hex() for k in publication_keys.values()}&reserved_keys:
                return False,"SUCCESSION_PUBLICATION_WITNESS_REUSE"
            checkpoint_succession=custody_checkpoint_config["succession_config"]
            checkpoint_rosters=[checkpoint_succession["initial_keys"]]+[
                decode_checkpoint_roster(event["incoming"]["payload"]["new_roster"])
                for event in checkpoint_succession["history"]]
            for checkpoint_keys in checkpoint_rosters:
                if set(checkpoint_keys)&reserved_names or {k.hex() for k in checkpoint_keys.values()}&reserved_keys:
                    return False,"CUSTODY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"
            checkpoint_publication_keys=checkpoint_publication_config["publication_keys"]
            if set(checkpoint_publication_keys)&reserved_names or {k.hex() for k in checkpoint_publication_keys.values()}&reserved_keys:
                return False,"CHECKPOINT_PUBLICATION_WITNESS_REUSE"
            registry_succession=publication_registry_checkpoint_config["succession_config"]
            registry_rosters=[registry_succession["initial_keys"]]+[
                decode_publication_registry_roster(event["incoming"]["payload"]["new_roster"])
                for event in registry_succession["history"]]
            for registry_keys in registry_rosters:
                if set(registry_keys)&reserved_names or {k.hex() for k in registry_keys.values()}&reserved_keys:
                    return False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"
            registry_publication_keys=registry_checkpoint_publication_config["publication_keys"]
            if set(registry_publication_keys)&reserved_names or {k.hex() for k in registry_publication_keys.values()}&reserved_keys:
                return False,"REGISTRY_CHECKPOINT_PUBLICATION_WITNESS_REUSE"
            for observer_keys in (registry_publication_custody_config["keys_a"],registry_publication_custody_config["keys_b"]):
                if set(observer_keys)&reserved_names or {k.hex() for k in observer_keys.values()}&reserved_keys:
                    return False,"REGISTRY_PUBLICATION_CUSTODY_WITNESS_REUSE"
            for observer_keys in (publication_custody_config["keys_a"],publication_custody_config["keys_b"]):
                if set(observer_keys)&reserved_names or {k.hex() for k in observer_keys.values()}&reserved_keys:
                    return False,"PUBLICATION_CUSTODY_WITNESS_REUSE"
            for observer_keys in (external_custody_config["keys_a"],external_custody_config["keys_b"]):
                if set(observer_keys)&reserved_names or {k.hex() for k in observer_keys.values()}&reserved_keys:
                    return False,"EXTERNAL_CUSTODY_WITNESS_REUSE"
            result=verify_quarantine_replay(replay_parameters=replay_parameters,
                ledger=ledger,previous_ledger=previous_ledger,
                pinned_previous_sha256=pinned_previous_sha256,pinned_ledger_sha256=pinned_ledger_sha256,
                custody_keys=custody_keys,custody_signatures=custody_signatures)
            if not result[0]:
                return result
            if not db.in_transaction or _read(db)!=ledger:
                return False,"CONSUMPTION_FENCE_LOST"
            result=_verify_in_transaction(db=db,identity=registry_identity,**highwater)
            if result!=(True,"VERIFIED_CONSUMPTION_HIGHWATER_INFORMATIONAL_HOLD"):
                return False,"HIGHWATER_FENCE_DIVERGENCE"
            result=verify_admission_in_transaction(db=db,identity=registry_identity,
                highwater=highwater,admission=publication_admission)
            if result!=(True,"PUBLICATION_ADMISSION_VERIFIED_HOLD"):
                return result
            if not _marker_ok(db,registry_identity,admission_marker):
                return False,"MANDATORY_ADMISSION_MARKER_INVALID"
            runtime_result=_runtime_ok(registry_identity,admission_marker,runtime_attestation)
            if runtime_result!=(True,"VERIFIED_RUNTIME_SNAPSHOT_INFORMATIONAL_HOLD"):
                return runtime_result
            source_result=verify_source_binding(identity=registry_identity,
                marker_pin=admission_marker["pin"],runtime=runtime_attestation,
                evidence=source_evidence)
            if source_result!=(True,"VERIFIED_SOURCE_RUNTIME_BINDING_HOLD"):
                return source_result
            replay_current=replay_input(replay_parameters=replay_parameters,
                previous_ledger=previous_ledger,custody_keys=custody_keys,
                custody_signatures=custody_signatures,
                pinned_previous_sha256=pinned_previous_sha256,pinned_ledger_sha256=pinned_ledger_sha256)
            if (evidence_identity(**replay_input(**replay_original_args))!=replay_pin
                or evidence_identity(**replay_current)!=replay_pin):
                return False,"HISTORICAL_REPLAY_EVIDENCE_DIVERGENCE"
            transaction_current=dict(marker=dict(receipt=receipt,receipt_keys=receipt_keys,
                expected_subject_sha256=expected_subject_sha256),runtime=highwater,source=publication_admission)
            if evidence_checkpoint is not None:
                transaction_current["marker"]["evidence_checkpoint"]=evidence_checkpoint
            if activation_config is not None:
                transaction_current["marker"]["activation_config"]=activation_config
            transaction_current["marker"]["external_state_config"]=external_state_config
            transaction_current["marker"]["transition_config"]=transition_config
            transaction_current["marker"]["quarantine_history_sha256"]=quarantine_history_sha256
            transaction_current["marker"]["quarantine_checkpoint_config"]=quarantine_checkpoint_config
            transaction_current["marker"]["succession_publication_config"]=succession_publication_config
            transaction_current["marker"]["external_custody_config"]=external_custody_config
            transaction_current["marker"]["custody_registry_config"]=custody_registry_config
            transaction_current["marker"]["custody_checkpoint_config"]=custody_checkpoint_config
            transaction_current["marker"]["checkpoint_publication_config"]=checkpoint_publication_config
            transaction_current["marker"]["publication_custody_config"]=publication_custody_config
            transaction_current["marker"]["publication_registry_config"]=publication_registry_config
            transaction_current["marker"]["publication_registry_checkpoint_config"]=publication_registry_checkpoint_config
            transaction_current["marker"]["registry_checkpoint_publication_config"]=registry_checkpoint_publication_config
            transaction_current["marker"]["registry_publication_custody_config"]=registry_publication_custody_config
            if (evidence_identity(**transaction_original)!=transaction_pin
                or evidence_identity(**transaction_current)!=transaction_pin):
                return False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"
            if evidence_identity(marker=admission_marker,runtime=runtime_attestation,
                    source=source_evidence)!=initial_evidence:
                return False,"CONSTITUTIONAL_EVIDENCE_IDENTITY_DIVERGENCE"
            if evidence_identity(**original)!=initial_evidence:
                # Preserve specific cryptographic rejection reasons for invalid
                # external replacements, without using them for any write.
                if not _marker_ok(db,registry_identity,original["marker"]):
                    return False,"MANDATORY_ADMISSION_MARKER_INVALID"
                changed=_runtime_ok(registry_identity,original["marker"],original["runtime"])
                if changed!=(True,"VERIFIED_RUNTIME_SNAPSHOT_INFORMATIONAL_HOLD"):
                    return changed
                changed=verify_source_binding(identity=registry_identity,
                    marker_pin=original["marker"]["pin"],runtime=original["runtime"],
                    evidence=original["source"])
                if changed!=(True,"VERIFIED_SOURCE_RUNTIME_BINDING_HOLD"):
                    return changed
                return False,"CONSTITUTIONAL_EVIDENCE_IDENTITY_DIVERGENCE"
            state_result=verify_external_state(db=db,identity=registry_identity,
                marker_pin=admission_marker["pin"],highwater_pin=highwater["pinned_checkpoint_sha256"],
                count=len(highwater["history"]),activation_config=activation_config,
                checkpoint_config=evidence_checkpoint,**external_state_config)
            if state_result not in ((True,"VERIFIED_EXPLICIT_BOOTSTRAP_HOLD"),(True,"VERIFIED_EXTERNAL_ACTIVE_STATE_HOLD")):
                return state_result
            if state_result[1]=="VERIFIED_EXPLICIT_BOOTSTRAP_HOLD":
                if transition_config is not None:
                    return False,"BOOTSTRAP_TRANSITION_CONFIGURATION_CONFLICT"
            else:
                if type(transition_config) is not dict or set(transition_config)!={"previous","expected_previous_sha256","transition","expected_transition_sha256","transition_keys"}:
                    return False,"MONOTONIC_STATE_TRANSITION_REQUIRED"
                transition_result=verify_transition(
                    current=external_state_config["external_state"],
                    expected_current_sha256=external_state_config["expected_state_sha256"],
                    state_keys=external_state_config["state_keys"],**transition_config)
                if transition_result!=(True,"VERIFIED_MONOTONIC_STATE_TRANSITION_HOLD"):
                    return transition_result

            quarantine_result=_quarantine_ok(db,registry_identity,quarantine_history_sha256,admission_marker['pin'],quarantine_checkpoint_config,succession_publication_config,external_custody_config,custody_registry_config,custody_checkpoint_config,checkpoint_publication_config,publication_custody_config,publication_registry_config,publication_registry_checkpoint_config,registry_checkpoint_publication_config,registry_publication_custody_config)
            if not quarantine_result[0]:
                return quarantine_result
            next_history=history+[{"sequence":len(history)+1,"challenge":challenge,
                                  "receipt_sha256":_digest(receipt)}]
            expected_rows=validate_history(next_history)
            db.execute("INSERT INTO rio_v124_consumed VALUES (?,?)",(challenge,_digest(receipt)))
            rows=db.execute("SELECT challenge,receipt_sha256 FROM rio_v124_consumed LIMIT ?",(MAX_RECORDS+1,)).fetchall()
            if len(rows)!=len(next_history) or set(rows)!=expected_rows:
                return False,"HIGHWATER_CONSUMPTION_READBACK_MISMATCH"
            request_pin=enqueue_in_transaction(db, identity=registry_identity,
                prior_checkpoint_sha256=highwater["pinned_checkpoint_sha256"],
                previous_history=history, next_history=next_history)
            append_evidence(db,identity=registry_identity,sequence=len(next_history),
                challenge=challenge,receipt_sha256=_digest(receipt),
                request_sha256=request_pin,global_sha256=global_pin)
            if not _marker_ok(db,registry_identity,admission_marker):
                return False,"MANDATORY_ADMISSION_MARKER_INVALID"
            runtime_result=_runtime_ok(registry_identity,admission_marker,runtime_attestation)
            if runtime_result!=(True,"VERIFIED_RUNTIME_SNAPSHOT_INFORMATIONAL_HOLD"):
                return runtime_result
            source_result=verify_source_binding(identity=registry_identity,
                marker_pin=admission_marker["pin"],runtime=runtime_attestation,
                evidence=source_evidence)
            if source_result!=(True,"VERIFIED_SOURCE_RUNTIME_BINDING_HOLD"):
                return source_result
            replay_current=replay_input(replay_parameters=replay_parameters,
                previous_ledger=previous_ledger,custody_keys=custody_keys,
                custody_signatures=custody_signatures,
                pinned_previous_sha256=pinned_previous_sha256,pinned_ledger_sha256=pinned_ledger_sha256)
            if (evidence_identity(**replay_input(**replay_original_args))!=replay_pin
                or evidence_identity(**replay_current)!=replay_pin):
                return False,"HISTORICAL_REPLAY_EVIDENCE_DIVERGENCE"
            transaction_current=dict(marker=dict(receipt=receipt,receipt_keys=receipt_keys,
                expected_subject_sha256=expected_subject_sha256),runtime=highwater,source=publication_admission)
            if evidence_checkpoint is not None:
                transaction_current["marker"]["evidence_checkpoint"]=evidence_checkpoint
            if activation_config is not None:
                transaction_current["marker"]["activation_config"]=activation_config
            transaction_current["marker"]["external_state_config"]=external_state_config
            transaction_current["marker"]["transition_config"]=transition_config
            transaction_current["marker"]["quarantine_history_sha256"]=quarantine_history_sha256
            transaction_current["marker"]["quarantine_checkpoint_config"]=quarantine_checkpoint_config
            transaction_current["marker"]["succession_publication_config"]=succession_publication_config
            transaction_current["marker"]["external_custody_config"]=external_custody_config
            transaction_current["marker"]["custody_registry_config"]=custody_registry_config
            transaction_current["marker"]["custody_checkpoint_config"]=custody_checkpoint_config
            transaction_current["marker"]["checkpoint_publication_config"]=checkpoint_publication_config
            transaction_current["marker"]["publication_custody_config"]=publication_custody_config
            transaction_current["marker"]["publication_registry_config"]=publication_registry_config
            transaction_current["marker"]["publication_registry_checkpoint_config"]=publication_registry_checkpoint_config
            transaction_current["marker"]["registry_checkpoint_publication_config"]=registry_checkpoint_publication_config
            transaction_current["marker"]["registry_publication_custody_config"]=registry_publication_custody_config
            if (evidence_identity(**transaction_original)!=transaction_pin
                or evidence_identity(**transaction_current)!=transaction_pin):
                return False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"
            if evidence_identity(marker=admission_marker,runtime=runtime_attestation,
                    source=source_evidence)!=initial_evidence:
                return False,"CONSTITUTIONAL_EVIDENCE_IDENTITY_DIVERGENCE"
            if evidence_identity(**original)!=initial_evidence:
                # Preserve specific cryptographic rejection reasons for invalid
                # external replacements, without using them for any write.
                if not _marker_ok(db,registry_identity,original["marker"]):
                    return False,"MANDATORY_ADMISSION_MARKER_INVALID"
                changed=_runtime_ok(registry_identity,original["marker"],original["runtime"])
                if changed!=(True,"VERIFIED_RUNTIME_SNAPSHOT_INFORMATIONAL_HOLD"):
                    return changed
                changed=verify_source_binding(identity=registry_identity,
                    marker_pin=original["marker"]["pin"],runtime=original["runtime"],
                    evidence=original["source"])
                if changed!=(True,"VERIFIED_SOURCE_RUNTIME_BINDING_HOLD"):
                    return changed
                return False,"CONSTITUTIONAL_EVIDENCE_IDENTITY_DIVERGENCE"
            quarantine_result=_quarantine_ok(db,registry_identity,quarantine_history_sha256,admission_marker['pin'],quarantine_checkpoint_config,succession_publication_config,external_custody_config,custody_registry_config,custody_checkpoint_config,checkpoint_publication_config,publication_custody_config,publication_registry_config,publication_registry_checkpoint_config,registry_checkpoint_publication_config,registry_publication_custody_config)
            if not quarantine_result[0]:
                return quarantine_result
            db.commit()
            return True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"
        finally:
            if db.in_transaction:
                db.rollback()
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,IndexError,OverflowError,RecursionError,RuntimeError,InvalidSignature):
        return False,"INVALID_RECEIPT_CONSUMPTION"

def execution_permitted(*args,**kwargs):
    return False
