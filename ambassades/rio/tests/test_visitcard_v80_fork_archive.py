"""RIO v8.0 durable incident custody, rollback and reconciliation regressions."""
import base64
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from test_visitcard_v79_historical_roots import V79HistoricalRootsTests, digest
from visitcard_v80_fork_archive import (
    DOMAIN, GENESIS, SCOPE, initialize_archive,
    append_fork_archive_entry, inspect_fork_archive, execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class V80ForkArchiveTests(unittest.TestCase):
    def setUp(self):
        self.f=V79HistoricalRootsTests("test_pinned_dual_roots_cover_all_epochs")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        initialize_archive(self.db)
        self.seq=0
        self.head=GENESIS
        original=self.f.f.checkpoints["custodian-one"][0]
        alter=dict(original["payload"])
        alter["event_prefix_sha256"]="f"*64
        alternative=self.f.f.sign("custodian-one",alter)
        self.fork={
            "signer_id":"custodian-one",
            "epoch":1,
            "conflicting_checkpoint":alternative,
        }

    def baseline(self):
        return dict(
            v78_parameters=self.f.v78(),
            independent_observers=self.f.observers,
            root_attestations=self.f.attestations,
            equivocation_proofs=[],
            independently_pinned_epoch=self.f.f.epoch,
            independently_pinned_root_sha256=self.f.head,
            independently_pinned_evidence_sha256=self.f.pin,
        )

    def entry(self,kind="FORK_INCIDENT",fork=None,reference=None,note=None,
              sequence=None,previous=None):
        p={
            "version":1,"scope":SCOPE,
            "sequence":self.seq+1 if sequence is None else sequence,
            "previous_sha256":self.head if previous is None else previous,
            "kind":kind,
            "fork":self.fork if fork is None and kind=="FORK_INCIDENT" else fork,
            "referenced_incident_sha256":reference,
            "note_sha256":note,"go13":"HOLD",
        }
        signatures={}
        for name,key in self.f.private.items():
            signatures[name]=encoded(
                key.sign(DOMAIN+name.encode()+b"\x00"+_canonical(p)))
        return {"payload":p,"signatures":signatures}

    def append(self,item=None,**kw):
        return append_fork_archive_entry(
            self.db,entry=self.entry() if item is None else item,
            v79_parameters=self.baseline(),
            pinned_sequence=kw.get("sequence",self.seq),
            pinned_head_sha256=kw.get("head",self.head))

    def saved(self,item=None):
        result=self.append(item)
        self.assertTrue(result[0],result)
        self.seq,self.head=result[2:]
        return result

    def inspect(self,**kw):
        return inspect_fork_archive(self.db,
            v79_parameters=self.baseline(),
            pinned_sequence=kw.get("sequence",self.seq),
            pinned_head_sha256=kw.get("head",self.head))

    def test_empty_archive_verified_informational(self):
        self.assertEqual(self.inspect(),
                         (True,"VERIFIED_INFORMATIONAL_GO13_HOLD"))

    def test_signed_conflicting_fork_archived_and_quarantined(self):
        self.saved()
        self.assertEqual(self.inspect(),
                         (False,"FORK_INCIDENT_QUARANTINED_GO13_HOLD"))

    def test_restart_reverification_after_fork(self):
        self.saved()
        # Copy signed records to a new independent SQLite connection.
        other=sqlite3.connect(":memory:")
        try:
            initialize_archive(other)
            rows=self.db.execute(
                "SELECT sequence,evidence_json,previous_sha256,head_sha256 "
                "FROM rio_v80_fork_archive").fetchall()
            other.executemany(
                "INSERT INTO rio_v80_fork_archive VALUES(?,?,?,?)",rows)
            other.commit()
            self.assertEqual(inspect_fork_archive(other,
                v79_parameters=self.baseline(),
                pinned_sequence=self.seq,
                pinned_head_sha256=self.head)[1],
                "FORK_INCIDENT_QUARANTINED_GO13_HOLD")
        finally:
            other.close()

    def test_reconciliation_note_does_not_clear_incident(self):
        self.saved()
        note=self.entry(kind="RECONCILIATION_NOTE",
                        reference=digest(self.fork),note="a"*64)
        self.saved(note)
        self.assertEqual(self.inspect()[1],
                         "FORK_INCIDENT_QUARANTINED_GO13_HOLD")

    def test_reconciliation_without_prior_incident_rejected(self):
        note=self.entry(kind="RECONCILIATION_NOTE",
                        reference="b"*64,note="a"*64)
        self.assertFalse(self.append(note)[0])

    def test_unsigned_record_rejected(self):
        item=self.entry()
        item["signatures"].pop("independent-root-b")
        self.assertFalse(self.append(item)[0])

    def test_forged_signature_rejected(self):
        item=self.entry()
        item["signatures"]["independent-root-a"]=item["signatures"][
            "independent-root-b"]
        self.assertFalse(self.append(item)[0])

    def test_forged_fork_does_not_create_incident(self):
        item=self.entry()
        p=dict(item["payload"])
        fork=dict(self.fork)
        fork["signer_id"]="custodian-two"
        p["fork"]=fork
        item=self.entry(fork=fork)
        self.assertFalse(self.append(item)[0])

    def test_conflicting_replay_event_rejected(self):
        self.saved()
        item=self.entry()
        self.assertFalse(self.append(item)[0])

    def test_stale_cas_denied(self):
        self.saved()
        item=self.entry(kind="RECONCILIATION_NOTE",
                        reference=digest(self.fork),note="a"*64)
        self.assertEqual(self.append(item,sequence=0,head=GENESIS)[1],
                         "ARCHIVE_CAS_OR_CHAIN_INVALID")

    def test_missing_entry_detected_from_highwater_pin(self):
        self.saved()
        self.db.execute("DROP TRIGGER rio_v80_archive_no_delete")
        self.db.execute("DELETE FROM rio_v80_fork_archive")
        self.db.commit()
        self.assertEqual(self.inspect()[1],"ARCHIVE_ROLLBACK_OR_CORRUPTION")

    def test_mutation_prevented_by_immutable_trigger(self):
        self.saved()
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(
                "UPDATE rio_v80_fork_archive SET evidence_json='{}'")
        self.db.rollback()

    def test_wrong_external_head_pin_rejected(self):
        self.saved()
        self.assertEqual(self.inspect(head="c"*64)[1],
                         "ARCHIVE_ROLLBACK_OR_CORRUPTION")

    def test_invalid_fork_identical_checkpoint_rejected(self):
        item=self.entry(fork={"signer_id":"custodian-one","epoch":1,
            "conflicting_checkpoint":self.f.f.checkpoints[
                "custodian-one"][0]})
        self.assertFalse(self.append(item)[0])

    def test_entry_without_hold_rejected(self):
        item=self.entry()
        item["payload"]["go13"]="GO"
        self.assertFalse(self.append(item)[0])

    def test_no_production_permissions(self):
        self.assertFalse(execution_permitted())
