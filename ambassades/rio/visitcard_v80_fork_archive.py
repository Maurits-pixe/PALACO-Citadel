"""RIO v8.0 immutable fork-evidence archive and witness reconciliation notes.

The append-only local journal is independently reverified from signed bytes.
Forks can be recorded and referenced, never cleared by a reconciliation note.
Externally pinned latest-head custody and real witness independence are
requirements outside this module. GO-13 DRAFT/HOLD/DENY.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from visitcard_v79_historical_roots import verify_historical_roots_and_forks
from visitcard_v78_historical_inclusion import DOMAIN as V78_DOMAIN
from visitcard_v78_historical_inclusion import SCOPE as V78_SCOPE
from visitcard_v78_historical_inclusion import FIELDS as V78_FIELDS
from visitcard_v74_trusted_time import _signed, _digest
from visitcard_v73_auditor_succession import _sig
from visitcard_witness_enrollment import _canonical
from visitcard_release_review import _hex

DOMAIN = b"PALACO-RIO-V80-FORK-INCIDENT-ARCHIVE\x00"
GENESIS = hashlib.sha256(b"PALACO-RIO-V80-FORK-ARCHIVE-GENESIS").hexdigest()
SCOPE = "RIO-VISITCARD-V8.0-FORK-ARCHIVE"
MAX_ENTRIES = 4096
MAX_BYTES = 16384
FIELDS = {
    "version", "scope", "sequence", "previous_sha256", "kind",
    "fork", "referenced_incident_sha256", "note_sha256", "go13",
}


def initialize_archive(db: sqlite3.Connection) -> None:
    if not isinstance(db, sqlite3.Connection) or db.in_transaction:
        raise ValueError("invalid archive connection")
    db.executescript("""
    CREATE TABLE IF NOT EXISTS rio_v80_fork_archive(
      sequence INTEGER PRIMARY KEY,
      evidence_json TEXT NOT NULL,
      previous_sha256 TEXT NOT NULL,
      head_sha256 TEXT NOT NULL
    );
    CREATE TRIGGER IF NOT EXISTS rio_v80_archive_no_update
      BEFORE UPDATE ON rio_v80_fork_archive
      BEGIN SELECT RAISE(ABORT,'immutable fork archive'); END;
    CREATE TRIGGER IF NOT EXISTS rio_v80_archive_no_delete
      BEFORE DELETE ON rio_v80_fork_archive
      BEGIN SELECT RAISE(ABORT,'immutable fork archive'); END;
    """)


def _verify_fork(fork: Any, custodians: Mapping[str, bytes],
                 historical_checkpoints: Mapping[str, list[dict]]) -> bool:
    if not isinstance(fork, dict) or set(fork) != {
        "signer_id", "epoch", "conflicting_checkpoint"
    }:
        return False
    signer, epoch = fork["signer_id"], fork["epoch"]
    if (signer not in custodians or type(epoch) is not int
        or not 1 <= epoch <= len(historical_checkpoints[signer])):
        return False
    original = historical_checkpoints[signer][epoch - 1]
    alternate = fork["conflicting_checkpoint"]
    claim = _signed(alternate, public_key=custodians[signer],
                    signer_id=signer, domain=V78_DOMAIN,
                    scope=V78_SCOPE, fields=V78_FIELDS)
    first = original["payload"]
    return bool(
        type(claim["epoch"]) is int and claim["epoch"] == epoch
        and claim["previous_checkpoint_sha256"] ==
            first["previous_checkpoint_sha256"]
        and claim["go13"] == "HOLD"
        and claim != first and _digest(alternate) != _digest(original)
    )


def _chain(db: sqlite3.Connection, *,
           custodians: Mapping[str, bytes],
           historical_checkpoints: Mapping[str, list[dict]],
           observers: Mapping[str, bytes],
           ) -> tuple[int, str, set[str]] | None:
    try:
        if len(observers) != 2 or len(set(observers.values())) != 2:
            return None
        rows = db.execute(
            "SELECT sequence,evidence_json,previous_sha256,head_sha256 "
            "FROM rio_v80_fork_archive ORDER BY sequence").fetchall()
        if len(rows) > MAX_ENTRIES:
            return None
        prior = GENESIS
        incidents: set[str] = set()
        for index, (seq, raw, previous, saved) in enumerate(rows, 1):
            if (type(seq) is not int or seq != index or previous != prior
                or not isinstance(raw, str) or
                not 0 < len(raw.encode()) <= MAX_BYTES or not _hex(saved)):
                return None
            entry = json.loads(raw)
            if (not isinstance(entry, dict)
                or set(entry) != {"payload", "signatures"}
                or _canonical(entry) != raw.encode()):
                return None
            p = entry["payload"]
            if (not isinstance(p, dict) or set(p) != FIELDS
                or type(p["version"]) is not int or p["version"] != 1
                or p["scope"] != SCOPE or p["go13"] != "HOLD"
                or type(p["sequence"]) is not int or p["sequence"] != index
                or p["previous_sha256"] != prior):
                return None
            signatures = entry["signatures"]
            if not isinstance(signatures, dict) or set(signatures) != set(observers):
                return None
            data = _canonical(p)
            for signer, public_key in observers.items():
                Ed25519PublicKey.from_public_bytes(public_key).verify(
                    _sig(signatures[signer]),
                    DOMAIN + signer.encode() + b"\x00" + data,
                )
            if p["kind"] == "FORK_INCIDENT":
                if (p["referenced_incident_sha256"] is not None
                    or p["note_sha256"] is not None
                    or not _verify_fork(p["fork"], custodians,
                                        historical_checkpoints)):
                    return None
                fork_sha = _digest(p["fork"])
                if fork_sha in incidents:
                    return None
                incidents.add(fork_sha)
            elif p["kind"] == "RECONCILIATION_NOTE":
                if (p["fork"] is not None
                    or p["referenced_incident_sha256"] not in incidents
                    or not _hex(p["note_sha256"])):
                    return None
            else:
                return None
            expected = _digest({
                "version":1,"sequence":index,"previous_sha256":prior,
                "entry_sha256":_digest(entry),"go13":"HOLD"})
            if expected != saved:
                return None
            prior = expected
        return len(rows), prior, incidents
    except (sqlite3.Error, ValueError, TypeError, KeyError,
            AttributeError, OverflowError, InvalidSignature):
        return None


def inspect_fork_archive(db: sqlite3.Connection, *,
    v79_parameters: Mapping[str, Any],
    pinned_sequence: int, pinned_head_sha256: str,
) -> tuple[bool, str]:
    if (not isinstance(db, sqlite3.Connection) or db.in_transaction
        or type(pinned_sequence) is not int or not 0 <= pinned_sequence <= MAX_ENTRIES
        or not _hex(pinned_head_sha256)):
        return False, "INVALID_ARCHIVE_PIN"
    try:
        # The independent v7.9 root chain must verify without a fork claim;
        # incidents are verified separately and can never produce a PASS
        # on an execution or release authorization gate.
        baseline = dict(v79_parameters)
        if baseline.get("equivocation_proofs") != []:
            return False, "BASELINE_MUST_EXCLUDE_INCIDENT_EXHIBITS"
        ok, reason = verify_historical_roots_and_forks(**baseline)
        if not ok:
            return False, "V79_" + reason
        v78 = baseline["v78_parameters"]
        custodians = v78["v77_parameters"]["v76_parameters"][
            "independent_custodians"]
        observers = baseline["independent_observers"]
        db.execute("BEGIN")
        try:
            chain = _chain(db,custodians=custodians,
                           historical_checkpoints=v78["historical_checkpoints"],
                           observers=observers)
        finally:
            db.rollback()
        if chain is None or chain[:2] != (pinned_sequence, pinned_head_sha256):
            return False, "ARCHIVE_ROLLBACK_OR_CORRUPTION"
        if chain[2]:
            return False, "FORK_INCIDENT_QUARANTINED_GO13_HOLD"
        return True, "VERIFIED_INFORMATIONAL_GO13_HOLD"
    except (sqlite3.Error, ValueError, TypeError, KeyError,
            AttributeError, OverflowError):
        if db.in_transaction:
            db.rollback()
        return False, "ARCHIVE_INSPECTION_FAILED"


def append_fork_archive_entry(db: sqlite3.Connection, *,
    entry: Any, v79_parameters: Mapping[str, Any],
    pinned_sequence: int, pinned_head_sha256: str,
) -> tuple[bool, str, int | None, str | None]:
    if (not isinstance(db, sqlite3.Connection) or db.in_transaction
        or type(pinned_sequence) is not int or not 0 <= pinned_sequence < MAX_ENTRIES
        or not _hex(pinned_head_sha256)):
        return False, "INVALID_ARCHIVE_CAS", None, None
    try:
        baseline = dict(v79_parameters)
        if baseline.get("equivocation_proofs") != []:
            return False, "BASELINE_MUST_EXCLUDE_INCIDENT_EXHIBITS", None, None
        ok, reason = verify_historical_roots_and_forks(**baseline)
        if not ok:
            return False, "V79_" + reason, None, None
        v78 = baseline["v78_parameters"]
        custodians = v78["v77_parameters"]["v76_parameters"][
            "independent_custodians"]
        observers = baseline["independent_observers"]
        db.execute("BEGIN IMMEDIATE")
        current = _chain(db,custodians=custodians,
            historical_checkpoints=v78["historical_checkpoints"],
            observers=observers)
        if current is None or current[:2] != (pinned_sequence,pinned_head_sha256):
            db.rollback()
            return False, "ARCHIVE_CAS_OR_CHAIN_INVALID", None, None
        if not isinstance(entry, dict) or set(entry) != {"payload","signatures"}:
            db.rollback()
            return False, "INVALID_ARCHIVE_ENTRY", None, None
        raw = _canonical(entry)
        if len(raw) > MAX_BYTES:
            db.rollback()
            return False, "ARCHIVE_ENTRY_TOO_LARGE", None, None
        index = pinned_sequence + 1
        head = _digest({"version":1,"sequence":index,
                        "previous_sha256":pinned_head_sha256,
                        "entry_sha256":_digest(entry),"go13":"HOLD"})
        db.execute(
            "INSERT INTO rio_v80_fork_archive "
            "(sequence,evidence_json,previous_sha256,head_sha256) "
            "VALUES(?,?,?,?)", (index,raw.decode(),pinned_head_sha256,head))
        verified = _chain(db,custodians=custodians,
            historical_checkpoints=v78["historical_checkpoints"],
            observers=observers)
        if verified is None or verified[:2] != (index,head):
            db.rollback()
            return False, "INVALID_SIGNED_ARCHIVE_EVIDENCE", None, None
        db.commit()
        return True, "RECORDED_QUARANTINED_GO13_HOLD", index, head
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError,
            OverflowError,InvalidSignature):
        if db.in_transaction:
            db.rollback()
        return False, "ARCHIVE_APPEND_FAILED", None, None


def execution_permitted(*_args: Any, **_kwargs: Any) -> bool:
    return False
