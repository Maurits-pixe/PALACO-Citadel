"""Offline authenticated snapshot conflicts; no execution authority.

Independent pins and roster history are required. Persistence/publication
of the ledger is the responsibility of an external trusted custodian.
"""
from cryptography.exceptions import InvalidSignature
from visitcard_v74_trusted_time import _digest
from visitcard_v113_snapshot_attestation import subject, verify_attestation
from visitcard_v114_snapshot_succession import verify_snapshot_succession
from visitcard_v101_archive_succession import MAX_EPOCHS

SCOPE="RIO-VISITCARD-V11.7-SNAPSHOT-CONFLICT"
GENESIS=_digest({"scope":SCOPE,"go13":"HOLD"})
MAX_CONFLICTS=4096

def verify_conflict_ledger(*,snapshot_succession,ledger,previous_ledger,
                           pinned_previous_sha256,pinned_ledger_sha256):
    try:
        ok,reason=verify_snapshot_succession(**snapshot_succession)
        if not ok:
            return False,"V114_"+reason
        if (type(ledger) is not list or type(previous_ledger) is not list
            or not 0<=len(previous_ledger)<=len(ledger)<=MAX_CONFLICTS
            or ledger[:len(previous_ledger)]!=previous_ledger
            or _digest(previous_ledger)!=pinned_previous_sha256
            or _digest(ledger)!=pinned_ledger_sha256):
            return False,"SNAPSHOT_CONFLICT_LEDGER_ROLLBACK_OR_FORK"
        rosters=[snapshot_succession["initial_roster"]]+[
            e["payload"]["new_roster"] for e in snapshot_succession["history"]]
        previous=GENESIS
        seen=set()
        for sequence,record in enumerate(ledger,1):
            if (type(record) is not dict or set(record)!={
                "scope","sequence","previous_sha256","generation","left","right","go13"}
                or record["scope"]!=SCOPE or record["go13"]!="HOLD"
                or type(record["sequence"]) is not int or record["sequence"]!=sequence
                or record["previous_sha256"]!=previous):
                raise ValueError("invalid conflict record")
            g=record["generation"]
            if type(g) is not int or not 0<=g<len(rosters):
                raise ValueError("invalid generation")
            keys={n:bytes.fromhex(k) for n,k in rosters[g].items()}
            subjects=[]
            for side in ("left","right"):
                view=record[side]
                if type(view) is not dict or set(view)!={"checkpoint","history_pin","pins","signatures"}:
                    raise ValueError("invalid view")
                verify_attestation(generation=g,witness_keys=keys,**view)
                subjects.append(subject(g,view["checkpoint"],view["history_pin"],view["pins"]))
            left,right=subjects
            # A changed full-history pin alone can reflect a legitimate
            # later extension. Require the same checkpoint and history context.
            if (left["checkpoint_sha256"]!=right["checkpoint_sha256"]
                or left["history_sha256"]!=right["history_sha256"]
                or left["snapshot_pins"]==right["snapshot_pins"]):
                return False,"SNAPSHOT_CONFLICT_NOT_ESTABLISHED"
            pair=tuple(sorted(map(_digest,subjects)))
            if pair in seen:
                return False,"SNAPSHOT_CONFLICT_DUPLICATE"
            seen.add(pair)
            previous=_digest(record)
        if ledger:
            return False,"AUTHENTIC_SNAPSHOT_CONFLICT_QUARANTINED"
        return True,"VERIFIED_EMPTY_SNAPSHOT_CONFLICT_LEDGER_HOLD"
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,
            OverflowError,RecursionError,InvalidSignature):
        return False,"INVALID_SNAPSHOT_CONFLICT_EVIDENCE"

def execution_permitted(*args,**kwargs):
    return False
