"""Verify historical custody checkpoints with actual Ed25519 signatures."""
import copy
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
import test_visitcard_v205_custody_registry as fixture
import visitcard_v209_custody_checkpoint as checkpoint
from visitcard_v173_state_transition import roster
from visitcard_v74_trusted_time import _digest

class CustodyCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.CustodyRegistryTests("test_authentic_three_generations")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.s=self.f.f.s
        self.private=self.s.generate("registry-checkpoint")
        self.keys=self.s.public(self.private)
        for g in range(3):
            self.f.append(g)
        self.history=self.f.history
        self.chain=self.sign_chain(self.history)
        self.reserved={}
        for group in (self.s.initial,self.s.second,self.s.third,
                self.f.f.f.publication_private,self.f.f.f.observer_private_a,
                self.f.f.f.observer_private_b):
            self.reserved.update(self.s.public(group))

    def sign_chain(self,history):
        chain=[]
        previous=checkpoint.GENESIS
        for n in range(1,len(history)+1):
            p=checkpoint.subject(identity=self.f.identity,marker_pin=self.f.marker,
                history=history[:n],previous_checkpoint_pin=previous,witness_keys=self.keys)
            env=self.s.envelope(p,checkpoint.DOMAIN,self.private)
            chain.append(env)
            previous=_digest(env)
        return chain

    def args(self):
        return dict(identity=self.f.identity,marker_pin=self.f.marker,checkpoints=self.chain,
            expected_history_sha256=_digest(self.history),expected_end_sha256=self.history[-1]["entry_sha256"],
            expected_checkpoint_sha256=_digest(self.chain[-1]),
            previous_checkpoint_sha256=_digest(self.chain[1]),minimum_count=2,
            witness_keys=self.keys,expected_roster_sha256=roster(self.keys),
            reserved_names=list(self.reserved),reserved_public_keys=list(self.reserved.values()))

    def verify(self,db=None,**changes):
        target=self.db if db is None else db
        result=checkpoint.inspect(db=target,**dict(self.args(),**changes))
        self.assertFalse(target.in_transaction)
        return result

    def test_authentic_three_checkpoint_chain(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_SIGNED_CUSTODY_CHECKPOINT_CHAIN_HOLD"))

    def test_genesis_trusted_prefix(self):
        self.assertTrue(self.verify(minimum_count=1,previous_checkpoint_sha256=_digest(self.chain[0]))[0])

    def test_current_trusted_prefix(self):
        self.assertTrue(self.verify(minimum_count=3,previous_checkpoint_sha256=_digest(self.chain[2]))[0])

    def test_missing_checkpoint(self):
        self.assertEqual(self.verify(checkpoints=self.chain[:-1]),(False,"CUSTODY_CHECKPOINT_CHAIN_INVALID"))

    def test_wrong_current_pin(self):
        self.assertEqual(self.verify(expected_checkpoint_sha256="f"*64),(False,"CUSTODY_CHECKPOINT_CURRENT_PIN_DIVERGENCE"))

    def test_wrong_trusted_prefix_pin(self):
        self.assertEqual(self.verify(previous_checkpoint_sha256="f"*64),(False,"CUSTODY_CHECKPOINT_TRUSTED_PREFIX_DIVERGENCE"))

    def test_wrong_history_pin(self):
        self.assertEqual(self.verify(expected_history_sha256="f"*64),(False,"CUSTODY_CHECKPOINT_REGISTRY_DIVERGENCE"))

    def test_wrong_end_pin(self):
        self.assertEqual(self.verify(expected_end_sha256="f"*64),(False,"CUSTODY_CHECKPOINT_REGISTRY_DIVERGENCE"))

    def test_wrong_roster_pin(self):
        self.assertEqual(self.verify(expected_roster_sha256="f"*64),(False,"CUSTODY_CHECKPOINT_ROSTER_DIVERGENCE"))

    def test_boolean_minimum(self):
        self.assertFalse(self.verify(minimum_count=True)[0])

    def test_future_minimum(self):
        self.assertEqual(self.verify(minimum_count=4),(False,"CUSTODY_CHECKPOINT_ROLLBACK"))

    def test_forged_historical_signature(self):
        chain=copy.deepcopy(self.chain)
        sig=chain[0]["signatures"]
        names=list(sig)
        sig[names[0]]=sig[names[1]]
        self.assertFalse(self.verify(checkpoints=chain)[0])

    def test_signed_wrong_predecessor(self):
        chain=copy.deepcopy(self.chain)
        p=dict(chain[-1]["payload"],previous_checkpoint_sha256="f"*64)
        chain[-1]=self.s.envelope(p,checkpoint.DOMAIN,self.private)
        self.assertFalse(self.verify(checkpoints=chain,expected_checkpoint_sha256=_digest(chain[-1]))[0])

    def test_signed_conflicting_history(self):
        chain=copy.deepcopy(self.chain)
        p=dict(chain[-1]["payload"],history_sha256="f"*64)
        chain[-1]=self.s.envelope(p,checkpoint.DOMAIN,self.private)
        self.assertFalse(self.verify(checkpoints=chain,expected_checkpoint_sha256=_digest(chain[-1]))[0])

    def test_retired_key_reuse(self):
        name=next(iter(self.private))
        self.private[name]=self.s.initial["initial-a"]
        self.keys=self.s.public(self.private)
        self.chain=self.sign_chain(self.history)
        self.assertEqual(self.verify(),(False,"CUSTODY_CHECKPOINT_WITNESS_REUSE"))

    def test_reserved_name_reuse(self):
        self.assertEqual(self.verify(reserved_names=list(self.keys)),(False,"CUSTODY_CHECKPOINT_WITNESS_REUSE"))

    def test_privileged_tail_deletion_with_old_signed_anchors(self):
        self.db.execute("DROP TRIGGER main.rio_v204_no_delete")
        self.db.execute("DELETE FROM main.rio_v204_external_custody WHERE generation>0")
        self.db.commit()
        self.assertEqual(self.verify(checkpoints=self.chain[:1],
            expected_history_sha256=_digest(self.history[:1]),expected_end_sha256=self.history[0]["entry_sha256"],
            expected_checkpoint_sha256=_digest(self.chain[0])),(False,"CUSTODY_CHECKPOINT_ROLLBACK"))

    def test_old_backup_rejected(self):
        with closing(sqlite3.connect(":memory:")) as backup:
            self.db.backup(backup)
            backup.execute("DROP TRIGGER main.rio_v204_no_delete")
            backup.execute("DELETE FROM main.rio_v204_external_custody WHERE generation=2")
            backup.commit()
            self.assertEqual(self.verify(backup,minimum_count=3,previous_checkpoint_sha256=_digest(self.chain[2])),
                (False,"CUSTODY_CHECKPOINT_ROLLBACK"))

    def test_persistent_reopen(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"registry.sqlite"
            with closing(sqlite3.connect(path)) as target:
                self.db.backup(target)
            with closing(sqlite3.connect(path)) as reopened:
                self.assertTrue(self.verify(reopened)[0])

    def test_transaction_ownership(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.assertTrue(checkpoint.verify_in_transaction(db=self.db,**self.args())[0])
            self.assertFalse(checkpoint.inspect(db=self.db,**self.args())[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_execution_denied(self):
        self.assertFalse(checkpoint.execution_permitted())
