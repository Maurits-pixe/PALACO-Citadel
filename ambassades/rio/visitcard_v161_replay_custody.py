"""Bound combined evidence and detach historical replay inputs.

Only the two documented generation maps accept integer keys. No live handles.
The global budget is a serialized fingerprint budget, not a process RAM limit.
"""
from visitcard_v154_evidence_identity import evidence_identity

GENERATION_MAPS=("snapshots_by_generation","attestations_by_generation")

def replay_input(*,replay_parameters,previous_ledger,custody_keys,custody_signatures,
                 pinned_previous_sha256,pinned_ledger_sha256):
    if type(replay_parameters) is not dict:
        raise ValueError("invalid replay parameters")
    params=dict(replay_parameters)
    for field in GENERATION_MAPS:
        if field in params:
            mapping=params[field]
            if (type(mapping) is not dict or len(mapping)>8192
                or any(type(k) is not int or not 0<=k<=8191 for k in mapping)):
                raise ValueError("invalid generation mapping")
            params[field]={str(k):v for k,v in mapping.items()}
    return dict(marker=params,runtime=dict(previous_ledger=previous_ledger,
        pinned_previous_sha256=pinned_previous_sha256,pinned_ledger_sha256=pinned_ledger_sha256),
        source=dict(keys=custody_keys,signatures=custody_signatures))

def replay_parameters_from_snapshot(snapshot):
    params=dict(snapshot["marker"])
    for field in GENERATION_MAPS:
        if field in params:
            params[field]={int(k):v for k,v in params[field].items()}
    return params

def global_identity(source,transaction,replay):
    return evidence_identity(marker=source,runtime=transaction,source=replay)

def execution_permitted(*args,**kwargs):
    return False
