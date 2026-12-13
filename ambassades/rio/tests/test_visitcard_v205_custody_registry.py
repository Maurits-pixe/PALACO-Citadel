"""Verify durable custody index against separately retained test anchors."""
import sqlite3
import unittest
from contextlib import closing
from unittest.mock import patch
import test_visitcard_v195_rotated_admission as fixture
import visitcard_v192_rotated_quarantine_checkpoint as checkpoint
import visitcard_v204_external_custody_registry as registry
from visitcard_v173_state_transition import roster
from visitcard_v74_trusted_time import _digest

class CustodyRegistryTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedAdmissionTests("test_two_rotations_admit")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.identity=self.f.s.identity
        self.marker=self.f.s.marker
        # Standalone registry tests start with an empty disposable index.
        self.db.execute("DROP TABLE main.rio_v204_external_custody")
        self.db.commit()
        registry.initialize(self.db,identity=self.identity)
        self.history=[]
        self.configs=[self.config(g) for g in range(3)]

    def config(self,g):
        s=self.f.s
        lineage=self.f.config["succession_config"]["history"][:g]
        groups=[s.initial,s.second,s.third]
        prev=max(0,g-1)
        def env(n):
            p=checkpoint.subject(identity=self.identity,marker_pin=self.marker,history=[],
                generation=n,succession_prefix=lineage[:n],witness_keys=s.public(groups[n]))
            return s.envelope(p,checkpoint.DOMAIN,groups[n])
        initial=s.public(groups[0])
        current=s.public(groups[g])
        cp=dict(history=[],previous_history=[],checkpoint=env(g),
            expected_checkpoint_sha256=_digest(env(g)),previous_checkpoint=env(prev),
            expected_previous_sha256=_digest(env(prev)),previous_generation=prev,
            succession_config=dict(initial_keys=initial,expected_initial_roster_sha256=roster(initial),
                history=lineage,previous_history=lineage[:prev],
                expected_history_sha256=_digest(lineage),
                expected_previous_history_sha256=_digest(lineage[:prev]),
                expected_current_roster_sha256=roster(current)))
        receipts=self.f.pub_config["receipts"][:g+1]
        pub=dict(self.f.pub_config,receipts=receipts,previous_receipts=receipts[:prev+1],
            expected_receipts_sha256=_digest(receipts),
            expected_previous_receipts_sha256=_digest(receipts[:prev+1]))
        return dict(self.f.f.build_external_custody(cp,pub),publication_config=dict(pub,checkpoint_config=cp))

    def end(self,history):
        return history[-1]["entry_sha256"] if history else registry.GENESIS

    def args(self,g):
        config=self.configs[g]
        prefix=self.history[:g]
        item=registry.entry_subject(identity=self.identity,marker_pin=self.marker,
            publication_config=config["publication_config"],expected_a_sha256=config["expected_a_sha256"],
            expected_b_sha256=config["expected_b_sha256"],previous_entry_sha256=self.end(prefix))
        after=prefix+[item]
        return dict(identity=self.identity,marker_pin=self.marker,
            expected_history_sha256=_digest(self.history),expected_end_sha256=self.end(self.history),
            expected_next_history_sha256=_digest(after),expected_next_end_sha256=self.end(after),
            **config),after

    def append(self,g):
        args,after=self.args(g)
        self.assertEqual(registry.record(db=self.db,**args),(True,"CUSTODY_RECEIPTS_RECORDED_HOLD"))
        self.history=after

    def inspect(self,db=None,**changes):
        args=dict(identity=self.identity,expected_history_sha256=_digest(self.history),
            expected_end_sha256=self.end(self.history))
        args.update(changes)
        return registry.inspect(db=self.db if db is None else db,**args)

    def test_authentic_three_generations(self):
        for g in range(3):
            self.append(g)
        self.assertEqual(self.inspect(),(True,"VERIFIED_CUSTODY_RECEIPT_INDEX_HOLD"))

    def test_idempotent_latest(self):
        self.append(0)
        args,_=self.args(0)
        self.assertEqual(registry.record(db=self.db,**args),(True,"CUSTODY_RECEIPTS_ALREADY_RECORDED_HOLD"))

    def test_historical_replay_denied(self):
        self.append(0)
        self.append(1)
        args,_=self.args(0)
        self.assertEqual(registry.record(db=self.db,**args),(False,"CUSTODY_REGISTRY_HISTORICAL_CONFLICT"))

    def test_generation_gap(self):
        args,_=self.args(2)
        self.assertEqual(registry.record(db=self.db,**args),(False,"CUSTODY_REGISTRY_GENERATION_GAP"))

    def test_wrong_predecessor_anchor(self):
        args,_=self.args(0)
        args["expected_end_sha256"]="f"*64
        self.assertEqual(registry.record(db=self.db,**args),(False,"CUSTODY_REGISTRY_PREDECESSOR_DIVERGENCE"))

    def test_wrong_successor_anchor(self):
        args,_=self.args(0)
        args["expected_next_end_sha256"]="f"*64
        self.assertEqual(registry.record(db=self.db,**args),(False,"CUSTODY_REGISTRY_SUCCESSOR_DIVERGENCE"))
        self.assertTrue(self.inspect()[0])

    def test_forged_observer_pin(self):
        args,_=self.args(0)
        args["expected_a_sha256"]="f"*64
        self.assertFalse(registry.record(db=self.db,**args)[0])
        self.assertTrue(self.inspect()[0])

    def test_backup_rollback(self):
        self.append(0)
        with closing(sqlite3.connect(":memory:")) as backup:
            self.db.backup(backup)
            self.append(1)
            self.assertEqual(self.inspect(backup),(False,"CUSTODY_REGISTRY_HISTORY_DIVERGENCE"))

    def test_privileged_tail_deletion(self):
        self.append(0)
        self.append(1)
        self.db.execute("DROP TRIGGER main.rio_v204_no_delete")
        self.db.execute("DELETE FROM main.rio_v204_external_custody WHERE generation=1")
        self.db.commit()
        self.assertEqual(self.inspect(),(False,"CUSTODY_REGISTRY_HISTORY_DIVERGENCE"))

    def test_regular_update_and_delete_blocked(self):
        self.append(0)
        for sql in ("UPDATE main.rio_v204_external_custody SET identity='x'",
                    "DELETE FROM main.rio_v204_external_custody"):
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(sql)
            self.db.rollback()
        self.assertTrue(self.inspect()[0])

    def test_atomic_storage_failure(self):
        args,_=self.args(0)
        self.db.execute("""CREATE TRIGGER main.test_v205_abort BEFORE INSERT ON rio_v204_external_custody
            BEGIN SELECT RAISE(ABORT,'test storage failure'); END""")
        self.db.commit()
        self.assertFalse(registry.record(db=self.db,**args)[0])
        self.assertTrue(self.inspect()[0])

    def test_readback_failure_rolls_back_insert(self):
        args,_=self.args(0)
        original=registry.read_history
        calls=[]
        def read(*a):
            calls.append(1)
            result=original(*a)
            return [] if len(calls)==2 else result
        with patch.object(registry,"read_history",side_effect=read):
            self.assertEqual(registry.record(db=self.db,**args),(False,"CUSTODY_REGISTRY_READBACK_DIVERGENCE"))
        self.assertTrue(self.inspect()[0])

    def test_persistent_file_copy_reopen(self):
        import tempfile
        from pathlib import Path
        self.append(0)
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"custody.sqlite"
            with closing(sqlite3.connect(path)) as target:
                self.db.backup(target)
            with closing(sqlite3.connect(path)) as reopened:
                self.assertTrue(self.inspect(reopened)[0])

    def test_caller_transaction_preserved(self):
        args,_=self.args(0)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.assertFalse(registry.record(db=self.db,**args)[0])
            self.assertFalse(self.inspect()[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_execution_denied(self):
        self.assertFalse(registry.execution_permitted())
