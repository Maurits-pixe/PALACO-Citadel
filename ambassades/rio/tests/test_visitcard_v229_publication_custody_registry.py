"""Durable publication custody index with real historical evidence and SQLite recovery."""
import copy
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import test_visitcard_v225_publication_custody as fixture
import visitcard_v228_publication_custody_registry as registry
import visitcard_v224_publication_custody as custody
import visitcard_v204_external_custody_registry as source
from visitcard_v173_state_transition import roster
from visitcard_v74_trusted_time import _digest

class PublicationCustodyRegistryTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.PublicationCustodyTests("test_authentic_four_observer_signatures")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.identity=self.f.f.f.f.identity
        self.marker=self.f.f.f.f.marker
        self.history=[]
        # Preserve the authentic three-generation source before using disposable prefixes.
        self.full=sqlite3.connect(":memory:")
        self.addCleanup(self.full.close)
        self.db.backup(self.full)
        self.db.execute("DROP TABLE IF EXISTS main.rio_v228_publication_custody")
        self.db.commit()
        registry.initialize(self.db,identity=self.identity)

    def prefix(self,g):
        # Only the disposable test source is truncated; the new index is untouched.
        self.db.execute("DROP TRIGGER IF EXISTS main.rio_v204_no_delete")
        self.db.execute("DELETE FROM main.rio_v204_external_custody WHERE generation>?",(g,))
        self.db.commit()
        self.db.execute("BEGIN")
        try:
            rows=source.read_history(self.db,self.identity)
        finally:
            self.db.rollback()
        self.assertEqual(len(rows),g+1)
        full=self.f.pub
        cp=full["checkpoint_config"]
        lineage=cp["succession_config"]["history"][:g]
        succession=dict(cp["succession_config"],history=lineage,previous_history=[],
            expected_history_sha256=_digest(lineage),expected_previous_history_sha256=_digest([]),
            expected_current_roster_sha256=roster(self.f.s.public(self.f.f.f.groups[g])))
        chain=cp["checkpoints"][:g+1]
        cfg=dict(cp,checkpoints=chain,succession_config=succession,
            expected_history_sha256=_digest(rows),expected_end_sha256=rows[-1]["entry_sha256"],
            expected_checkpoint_sha256=_digest(chain[-1]),trusted_checkpoint_sha256=_digest(chain[0]),
            minimum_count=1)
        receipts=full["receipts"][:g+1]
        pub=dict(full,checkpoint_config=cfg,receipts=receipts,
            expected_receipts_sha256=_digest(receipts),trusted_receipt_sha256=_digest(receipts[0]),
            minimum_count=1)
        args=self.f.args()
        args.pop("identity")
        args.pop("marker_pin")
        args["publication_config"]=pub
        for observer,private,domain,suffix in (("A",self.f.a,custody.DOMAIN_A,"a"),
                ("B",self.f.b,custody.DOMAIN_B,"b")):
            p=custody.subject(identity=self.identity,marker_pin=self.marker,receipts=receipts,
                checkpoints=chain,observer=observer,observer_keys=self.f.s.public(private))
            env=self.f.s.envelope(p,domain,private)
            args["observer_"+suffix]=env
            args["expected_"+suffix+"_sha256"]=_digest(env)
        return args

    def restore_source(self,g):
        self.full.execute("BEGIN")
        try:
            rows=source.read_history(self.full,self.identity)[:g+1]
        finally:
            self.full.rollback()
        self.db.execute("DROP TRIGGER IF EXISTS main.rio_v204_no_delete")
        self.db.execute("DELETE FROM main.rio_v204_external_custody")
        for row in rows:
            self.db.execute("INSERT INTO main.rio_v204_external_custody VALUES (?,?,?,?,?,?,?,?,?,?)",
                tuple(row[k] for k in source.FIELDS))
        self.db.commit()

    def args(self,g):
        self.restore_source(g)
        config=self.prefix(g)
        previous=self.history[-1]["entry_sha256"] if self.history else registry.GENESIS
        item=registry.entry_subject(identity=self.identity,marker_pin=self.marker,
            publication_config=config["publication_config"],expected_a_sha256=config["expected_a_sha256"],
            expected_b_sha256=config["expected_b_sha256"],previous_entry_sha256=previous)
        after=self.history+[item]
        return dict(identity=self.identity,marker_pin=self.marker,
            expected_history_sha256=_digest(self.history),expected_end_sha256=previous,
            expected_next_history_sha256=_digest(after),expected_next_end_sha256=item["entry_sha256"],
            **config),item

    def append(self,g):
        args,item=self.args(g)
        self.assertEqual(registry.record(db=self.db,**args),(True,"PUBLICATION_CUSTODY_RECEIPTS_RECORDED_HOLD"))
        self.history.append(item)
        self.assertTrue(self.inspect()[0])
        return args

    def inspect(self,db=None):
        target=self.db if db is None else db
        result=registry.inspect(db=target,identity=self.identity,
            expected_history_sha256=_digest(self.history),
            expected_end_sha256=self.history[-1]["entry_sha256"] if self.history else registry.GENESIS)
        self.assertFalse(target.in_transaction)
        return result

    def test_authentic_three_generations(self):
        for g in range(3):
            self.append(g)
        self.assertEqual(self.inspect(),(True,"VERIFIED_PUBLICATION_CUSTODY_RECEIPT_INDEX_HOLD"))

    def test_idempotent_latest(self):
        args=self.append(0)
        args.update(expected_history_sha256=_digest(self.history),
            expected_end_sha256=self.history[-1]["entry_sha256"])
        self.assertEqual(registry.record(db=self.db,**args),
            (True,"PUBLICATION_CUSTODY_RECEIPTS_ALREADY_RECORDED_HOLD"))
        self.assertTrue(self.inspect()[0])

    def test_gap(self):
        args,_=self.args(1)
        self.assertEqual(registry.record(db=self.db,**args),(False,"PUBLICATION_CUSTODY_REGISTRY_GENERATION_GAP"))
        self.assertTrue(self.inspect()[0])

    def test_wrong_predecessor(self):
        args,_=self.args(0)
        args["expected_end_sha256"]="f"*64
        self.assertEqual(registry.record(db=self.db,**args),(False,"PUBLICATION_CUSTODY_REGISTRY_PREDECESSOR_DIVERGENCE"))
        self.assertTrue(self.inspect()[0])

    def test_wrong_successor(self):
        args,_=self.args(0)
        args["expected_next_end_sha256"]="f"*64
        self.assertEqual(registry.record(db=self.db,**args),(False,"PUBLICATION_CUSTODY_REGISTRY_SUCCESSOR_DIVERGENCE"))
        self.assertTrue(self.inspect()[0])

    def test_forged_observer(self):
        args,_=self.args(0)
        env=copy.deepcopy(args["observer_b"])
        a,b=list(env["signatures"])
        env["signatures"][a]=env["signatures"][b]
        args.update(observer_b=env,expected_b_sha256=_digest(env))
        self.assertEqual(registry.record(db=self.db,**args),(False,"INVALID_PUBLICATION_CUSTODY"))
        self.assertTrue(self.inspect()[0])

    def test_historical_replay_conflict(self):
        args=self.append(0)
        self.append(1)
        self.restore_source(0)
        args.update(expected_history_sha256=_digest(self.history),
            expected_end_sha256=self.history[-1]["entry_sha256"])
        self.assertEqual(registry.record(db=self.db,**args),(False,"PUBLICATION_CUSTODY_REGISTRY_HISTORICAL_CONFLICT"))
        self.assertTrue(self.inspect()[0])

    def test_database_backup_rollback(self):
        self.append(0)
        backup=sqlite3.connect(":memory:")
        self.addCleanup(backup.close)
        self.db.backup(backup)
        self.append(1)
        self.assertEqual(self.inspect(backup),(False,"PUBLICATION_CUSTODY_REGISTRY_HISTORY_DIVERGENCE"))
        self.assertTrue(self.inspect()[0])

    def test_update_and_delete_blocked(self):
        self.append(0)
        for sql in ("UPDATE main.rio_v228_publication_custody SET observer_a_sha256='bad'",
                "DELETE FROM main.rio_v228_publication_custody"):
            with self.assertRaises(sqlite3.DatabaseError):
                self.db.execute(sql)
            self.db.rollback()
        self.assertTrue(self.inspect()[0])

    def test_privileged_delete_detected(self):
        self.append(0)
        self.db.execute("DROP TRIGGER main.rio_v228_no_delete")
        self.db.execute("DELETE FROM main.rio_v228_publication_custody")
        self.db.commit()
        self.assertEqual(self.inspect(),(False,"PUBLICATION_CUSTODY_REGISTRY_HISTORY_DIVERGENCE"))

    def test_atomic_insert_failure(self):
        self.append(0)
        args,_=self.args(1)
        self.db.execute("""CREATE TRIGGER main.test_abort_v228 BEFORE INSERT ON rio_v228_publication_custody
            BEGIN SELECT RAISE(ABORT,'test failure'); END""")
        self.db.commit()
        self.assertEqual(registry.record(db=self.db,**args),(False,"INVALID_PUBLICATION_CUSTODY_REGISTRY"))
        self.assertTrue(self.inspect()[0])

    def test_readback_failure_rolls_back(self):
        args,_=self.args(0)
        with patch.object(registry,"read_history",side_effect=[[],[]]):
            self.assertEqual(registry.record(db=self.db,**args),
                (False,"PUBLICATION_CUSTODY_REGISTRY_READBACK_DIVERGENCE"))
        self.assertTrue(self.inspect()[0])

    def test_persistent_reopen(self):
        self.append(0)
        with tempfile.TemporaryDirectory() as folder:
            path=Path(folder)/"custody.sqlite"
            with sqlite3.connect(path) as target:
                self.db.backup(target)
            target.close()
            reopened=sqlite3.connect(path)
            try:
                self.assertTrue(self.inspect(reopened)[0])
            finally:
                reopened.close()

    def test_caller_transaction_preserved(self):
        args,_=self.args(0)
        self.db.execute("BEGIN")
        try:
            self.assertEqual(registry.record(db=self.db,**args),(False,"PUBLICATION_CUSTODY_REGISTRY_RUNTIME_INVALID"))
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_execution_denied(self):
        self.assertFalse(registry.execution_permitted())
