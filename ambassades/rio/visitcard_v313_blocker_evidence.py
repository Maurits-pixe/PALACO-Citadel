"""RIO v31.3 independently attested external blocker evidence; HOLD only.

Opaque evidence bytes are authenticated, not interpreted as compliance.
No network retrieval, publication, storage or automatic blocker closure.
"""
import sqlite3

from cryptography.exceptions import InvalidTag
from visitcard_v312_governance_ledger import _inputs, _history, subject as ledger_subject, DOMAIN as LEDGER_DOMAIN
from visitcard_v311_governance_audit import BLOCKERS, _roles, _separate_historical
from visitcard_v305_encrypted_archive_ledger import replay
from visitcard_v306_key_rotation import REPLAY_FIELDS
from visitcard_v173_state_transition import roster, verify_envelope
from visitcard_v291_publication_history import _envelope
from visitcard_v288_producer_journal import _hash
from visitcard_v256_snapshot_admission import _pin
from visitcard_v266_anchor_ledger import ERRORS
from visitcard_witness_enrollment import _canonical

DOMAIN=b"PALACO-RIO-V313-BLOCKER-EVIDENCE\x00"
CHECKPOINT_DOMAIN=b"PALACO-RIO-V313-BLOCKER-EVIDENCE-CHECKPOINT\x00"
SET_DOMAIN=b"PALACO-RIO-V313-BLOCKER-EVIDENCE-SET\x00"
MAX_EVIDENCE=32768
MAX_ENVELOPE=8192
PASS="VERIFIED_BLOCKER_EVIDENCE_CANDIDATES_INFORMATIONAL_HOLD"


def evidence_subject(*, federation_id, audit_pin, ledger_head, ledger_checkpoint_pin,
                     blocker, evidence_pin, evidence_size, attestor_keys):
    if (type(blocker) is not str or blocker not in BLOCKERS
            or not all(_pin(p) for p in (federation_id,audit_pin,ledger_head,
                                        ledger_checkpoint_pin,evidence_pin))
            or type(evidence_size) is not int or not 1<=evidence_size<=MAX_EVIDENCE):
        raise ValueError("invalid blocker evidence subject")
    return dict(version=1,scope="RIO-V31.3-BLOCKER-EVIDENCE",
        federation_id=federation_id,audit_sha256=audit_pin,ledger_head_sha256=ledger_head,
        ledger_checkpoint_sha256=ledger_checkpoint_pin,blocker=blocker,
        evidence_sha256=evidence_pin,evidence_size=evidence_size,
        attestor_roster_sha256=roster(attestor_keys),disposition="CANDIDATE_ONLY",
        go13="HOLD",authorization="DENY")


def set_pin(entries):
    if (type(entries) is not tuple or len(entries)>len(BLOCKERS)
            or any(type(e) is not tuple or len(e)!=3 or type(e[0]) is not str
                   or e[0] not in BLOCKERS or not all(_pin(p) for p in e[1:]) for e in entries)
            or tuple(sorted(entries))!=entries or len({e[0] for e in entries})!=len(entries)
            or len({e[1] for e in entries})!=len(entries)
            or len({e[2] for e in entries})!=len(entries)):
        raise ValueError("invalid blocker evidence set")
    return _hash(SET_DOMAIN+_canonical(entries))


def checkpoint_subject(*,federation_id,audit_pin,ledger_head,ledger_checkpoint_pin,
                       entries,attestor_keys,checkpoint_keys):
    if not all(_pin(p) for p in (federation_id,audit_pin,ledger_head,ledger_checkpoint_pin)):
        raise ValueError("invalid evidence checkpoint")
    digest=set_pin(entries)
    present={e[0] for e in entries}
    return dict(version=1,scope="RIO-V31.3-BLOCKER-EVIDENCE-CHECKPOINT",
        federation_id=federation_id,audit_sha256=audit_pin,ledger_head_sha256=ledger_head,
        ledger_checkpoint_sha256=ledger_checkpoint_pin,entry_count=len(entries),
        evidence_set_sha256=digest,attestor_roster_sha256=roster(attestor_keys),
        checkpoint_roster_sha256=roster(checkpoint_keys),
        conditions={b:"ATTESTED_CANDIDATE" if b in present else "MISSING" for b in BLOCKERS},
        blockers=list(BLOCKERS),production_ready=False,go13="HOLD",authorization="DENY")


def _source(db,source):
    if type(source) is not dict or "db" in source:
        raise ValueError("invalid source")
    c,keys,p,manifest=_inputs(db,source["config"],source["reviewer_keys"],
        source["reviewer_roster_pin"],source["audit_raw"],source["expected_audit_sha256"])
    if type(source["witness_keys"]) is not dict:
        raise ValueError("invalid audit ledger witnesses")
    wk=dict(source["witness_keys"])
    roles=_roles(c,keys)
    if (roster(wk)!=source["witness_roster_pin"] or set(wk)&set(roles)
            or set(wk.values())&set(roles.values())):
        raise ValueError("audit ledger witness reuse")
    bindings,_=replay(**{k:c["ledger"][k] for k in REPLAY_FIELDS})
    _separate_historical(db,c["ledger"],bindings,wk)
    expected=ledger_subject(federation_id=p["federation_id"],count=source["expected_count"],
        head=source["expected_head"],minimum_count=source["minimum_count"],
        trusted_prefix_head=source["trusted_prefix_head"],
        reviewer_roster_pin=source["reviewer_roster_pin"],witness_keys=wk,
        latest_audit_pin=source["expected_audit_sha256"])
    verify_envelope(_envelope(source["checkpoint_raw"],MAX_ENVELOPE),
        source["expected_checkpoint_sha256"],wk,LEDGER_DOMAIN,expected)
    history=_history(db,p,c,keys)
    if (len(history)!=source["expected_count"]
            or history[-1]!=(source["expected_head"],source["expected_audit_sha256"],
                             source["audit_raw"],manifest)
            or history[source["minimum_count"]-1][0]!=source["trusted_prefix_head"]):
        raise ValueError("audit ledger divergence")
    roles.update(wk)
    return c,p,bindings,roles


def verify_in_transaction(*,db,source,evidence,attestor_keys,attestor_roster_pin,
        checkpoint_keys,checkpoint_roster_pin,expected_set_sha256,
        checkpoint_raw,expected_checkpoint_sha256):
    try:
        if type(db) is not sqlite3.Connection or not db.in_transaction:
            return False,"INVALID_BLOCKER_EVIDENCE_RUNTIME"
        if (type(source) is not dict or type(evidence) is not dict
                or len(evidence)>len(BLOCKERS) or type(attestor_keys) is not dict
                or type(checkpoint_keys) is not dict or not _pin(expected_set_sha256)):
            raise ValueError("invalid evidence configuration")
        src,items,ak,ck=map(dict,(source,evidence,attestor_keys,checkpoint_keys))
        if (roster(ak)!=attestor_roster_pin or roster(ck)!=checkpoint_roster_pin
                or set(ak)&set(ck) or set(ak.values())&set(ck.values())):
            raise ValueError("evidence witness divergence")
        c,p,bindings,roles=_source(db,src)
        for group in (ak,ck):
            if set(group)&set(roles) or set(group.values())&set(roles.values()):
                raise ValueError("evidence witness reuse")
            _separate_historical(db,c["ledger"],bindings,group)
        common=dict(federation_id=p["federation_id"],audit_pin=src["expected_audit_sha256"],
            ledger_head=src["expected_head"],ledger_checkpoint_pin=src["expected_checkpoint_sha256"])
        entries=[]
        for blocker,item in sorted(items.items()):
            if (type(item) is not tuple or len(item)!=4 or type(item[0]) is not bytes
                    or not 1<=len(item[0])<=MAX_EVIDENCE or not _pin(item[1])
                    or _hash(item[0])!=item[1] or not _pin(item[3])):
                raise ValueError("evidence bytes divergence")
            raw,pin,attestation,attestation_pin=item
            expected=evidence_subject(**common,blocker=blocker,evidence_pin=pin,
                evidence_size=len(raw),attestor_keys=ak)
            verify_envelope(_envelope(attestation,MAX_ENVELOPE),attestation_pin,ak,DOMAIN,expected)
            entries.append((blocker,pin,attestation_pin))
        entries=tuple(entries)
        if set_pin(entries)!=expected_set_sha256:
            raise ValueError("evidence set divergence")
        expected=checkpoint_subject(**common,entries=entries,attestor_keys=ak,checkpoint_keys=ck)
        verify_envelope(_envelope(checkpoint_raw,MAX_ENVELOPE),expected_checkpoint_sha256,
                        ck,CHECKPOINT_DOMAIN,expected)
        return True,PASS
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_BLOCKER_EVIDENCE_ATTESTATION"


def inspect(*,db,**config):
    if type(db) is not sqlite3.Connection or db.in_transaction:
        return False,"INVALID_BLOCKER_EVIDENCE_RUNTIME"
    try:
        db.execute("BEGIN")
        return verify_in_transaction(db=db,**config)
    except (InvalidTag,)+ERRORS:
        return False,"INVALID_BLOCKER_EVIDENCE_ATTESTATION"
    finally:
        if db.in_transaction:
            db.rollback()


def execution_permitted(*args,**kwargs):
    return False
