"""Bind local SQLite dependencies only at fixed verifier argument paths.

Runtime objects are never serialized or selected by archive data.
Caller must supply independently trusted, quiescent connections.
"""
import sqlite3

PATH = ("v98_parameters","v97_parameters","v96_parameters","v94_parameters",
        "v93_parameters","v92_parameters","v91_parameters","v90_parameters",
        "v89_parameters","v88_parameters","v87_parameters","v86_parameters",
        "v85_parameters")

def bind_runtime(decoded, runtime):
    if type(runtime) is not dict or set(runtime) != {
        "handoff_db","retention_db","challenge_db"}:
        raise ValueError("runtime roles incomplete")
    connections=list(runtime.values())
    if (len({id(db) for db in connections}) != 3 or
        any(type(db) is not sqlite3.Connection or db.in_transaction
            for db in connections)):
        raise ValueError("invalid runtime connections")
    node=decoded
    for field in PATH:
        node=node[field]
        if type(node) is not dict:
            raise ValueError("invalid runtime path")
    readback=node["v82_parameters"]
    if type(readback) is not dict:
        raise ValueError("invalid readback path")
    if ("handoff_db" in readback or "retention_db" in node or
        "challenge_db" in node):
        raise ValueError("archive supplied runtime dependency")
    # Verify all connections are live before injecting any.
    for db in connections:
        if db.execute("PRAGMA query_only").fetchone() != (1,):
            raise ValueError("runtime must be query-only")
    readback["handoff_db"]=runtime["handoff_db"]
    node["retention_db"]=runtime["retention_db"]
    node["challenge_db"]=runtime["challenge_db"]
    return decoded

def execution_permitted(*args, **kwargs):
    return False
