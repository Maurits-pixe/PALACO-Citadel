"""Append-only anchor ledger integration and atomicity regressions."""
import base64
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import visitcard_v266_anchor_ledger as ledger
from test_visitcard_v265_signed_anchor_registry import SignedRegistryTests
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class AnchorLedgerTests(unittest.TestCase):
    def setUp(self):
        self.f=SignedRegistryTests("test_genesis")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.entries=[]
        self.assertTrue(ledger.initialize(db=self.db,identity=self.f.identity,
            witness_keys=self.f.keys,expected_roster_sha256=ledger.roster(self.f.keys))[0])

    def config(self,previous=0,current=1):
        args=self.f.config(previous,current)
        del args["previous_transition_sha256"]
        end=self.entries[-1]["entry_pin"] if self.entries else ledger.ZERO
        item=dict(seq=len(self.entries)+1,identity=self.f.identity,
            previous_entry=end,receipt_pin=args["expected_transition_sha256"])
        item["entry_pin"]=_digest(item)
        args.update(expected_history_sha256=_digest(self.entries),expected_end_sha256=end,
            expected_next_history_sha256=_digest(self.entries+[item]),
            expected_next_end_sha256=item["entry_pin"])
        return args,item

    def state(self,db=None):
        db=self.db if db is None else db
        self.assertFalse(db.in_transaction)
        db.execute("BEGIN")
        try:
            return ledger._history(db,self.f.identity,self.f.keys,ledger.roster(self.f.keys))
        finally:
            db.rollback()

    def append(self,previous=0,current=1):
        args,item=self.config(previous,current)
        self.assertEqual(ledger.advance(db=self.db,**args),(True,"ANCHOR_LEDGER_ADVANCED_HOLD"))
        self.entries.append(item)
        self.assertEqual(self.state()[0],self.entries)
        return args

    def reject(self,args,reason):
        before=self.state()
        self.assertEqual(ledger.advance(db=self.db,**args),(False,reason))
        self.assertEqual(self.state(),before)

    def test_genesis(self):
        self.assertEqual(self.state(),([], (0,0,ledger.GENESIS,ledger.ZERO,ledger.EMPTY)))

    def test_three_signed_transitions(self):
        for i in range(3):
            self.append(i,i+1)
        self.assertEqual(self.state()[1][1],3)

    def test_stale_writer(self):
        args,_=self.config(0,2)
        self.append()
        self.reject(args,"ANCHOR_LEDGER_PREDECESSOR_DIVERGENCE")

    def test_wrong_predecessor_history(self):
        args,_=self.config()
        args["expected_history_sha256"]="f"*64
        self.reject(args,"ANCHOR_LEDGER_PREDECESSOR_DIVERGENCE")

    def test_wrong_predecessor_end(self):
        args,_=self.config()
        args["expected_end_sha256"]="f"*64
        self.reject(args,"ANCHOR_LEDGER_PREDECESSOR_DIVERGENCE")

    def test_wrong_successor_history(self):
        args,_=self.config()
        args["expected_next_history_sha256"]="f"*64
        self.reject(args,"ANCHOR_LEDGER_SUCCESSOR_DIVERGENCE")

    def test_wrong_successor_end(self):
        args,_=self.config()
        args["expected_next_end_sha256"]="f"*64
        self.reject(args,"ANCHOR_LEDGER_SUCCESSOR_DIVERGENCE")

    def test_update_delete_blocked(self):
        self.append()
        for sql in ("UPDATE "+ledger.TABLE+" SET identity=identity",
                    "DELETE FROM "+ledger.TABLE):
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(sql)
            self.db.rollback()
        self.assertEqual(self.state()[0],self.entries)

    def test_missing_historical_row(self):
        self.append()
        self.append(1,2)
        args,_=self.config(2,3)
        self.db.execute("DROP TRIGGER rio_v266_no_delete")
        self.db.execute("DELETE FROM "+ledger.TABLE+" WHERE seq=1")
        self.db.commit()
        self.assertEqual(ledger.advance(db=self.db,**args),(False,"INVALID_ANCHOR_LEDGER"))
        self.assertFalse(self.db.in_transaction)

    def test_forged_historical_signature_with_recomputed_hashes(self):
        first=self.append()
        args,_=self.config(1,2)
        env=first["transition"]
        env["signatures"]["anchor-a"]=base64.urlsafe_b64encode(bytes(64)).decode().rstrip("=")
        item=dict(seq=1,identity=self.f.identity,previous_entry=ledger.ZERO,receipt_pin=_digest(env))
        item["entry_pin"]=_digest(item)
        self.db.execute("DROP TRIGGER rio_v266_no_update")
        self.db.execute("UPDATE "+ledger.TABLE+" SET receipt=?,receipt_pin=?,entry_pin=?",
            (_canonical(env),item["receipt_pin"],item["entry_pin"]))
        self.db.execute("UPDATE "+ledger.HEAD+" SET end_pin=?,history_pin=?",
            (item["entry_pin"],_digest([item])))
        self.db.commit()
        args.update(expected_end_sha256=item["entry_pin"],expected_history_sha256=_digest([item]))
        self.assertEqual(ledger.advance(db=self.db,**args),(False,"INVALID_ANCHOR_LEDGER"))

    def test_head_update_abort_rolls_back_insert(self):
        args,_=self.config()
        self.db.execute("CREATE TRIGGER reject_head BEFORE UPDATE ON "+ledger.HEAD+
            " BEGIN SELECT RAISE(ABORT,'test failure'); END")
        self.db.commit()
        self.reject(args,"INVALID_ANCHOR_LEDGER")

    def test_readback_failure_rolls_back_both(self):
        args,_=self.config()
        before=self.state()
        with patch.object(ledger,"_history",side_effect=[before,before]):
            self.assertEqual(ledger.advance(db=self.db,**args),(False,"ANCHOR_LEDGER_READBACK_DIVERGENCE"))
        self.assertEqual(self.state(),before)

    def test_reopen(self):
        self.append()
        other=sqlite3.connect(self.f.path,timeout=0)
        self.addCleanup(other.close)
        self.assertEqual(self.state(other),self.state())

    def test_old_backup_rejected_by_external_pins(self):
        self.append()
        backup=sqlite3.connect(":memory:")
        self.addCleanup(backup.close)
        self.db.backup(backup)
        self.append(1,2)
        args,_=self.config(2,3)
        self.assertEqual(ledger.advance(db=backup,**args),(False,"ANCHOR_LEDGER_PREDECESSOR_DIVERGENCE"))
        self.assertEqual(self.state(backup)[1][1],1)

    def test_caller_transaction_preserved(self):
        args,_=self.config()
        self.db.execute("BEGIN")
        try:
            self.assertEqual(ledger.advance(db=self.db,**args),(False,"INVALID_ANCHOR_LEDGER_RUNTIME"))
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_execution_denied(self):
        self.assertFalse(ledger.execution_permitted())
