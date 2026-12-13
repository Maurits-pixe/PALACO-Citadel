"""Historical checkpoint succession and independent pin regressions."""
import base64
import copy
import unittest
import visitcard_v270_checkpoint_chain as chain
import test_visitcard_v269_anchor_ledger_checkpoint as fixture
from visitcard_v74_trusted_time import _digest

class CheckpointChainTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.LedgerCheckpointTests("test_authentic_four_distinct_keys")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.entries=self.f.entries
        self.identity=self.f.f.f.identity
        self.transition_keys=self.f.f.f.keys
        self.keys=self.f.keys
        self.chain=[]
        previous=chain.ZERO
        for i in range(1,4):
            head=(i,i,_digest(self.f.f.f.records[:i]),self.entries[i-1]["entry_pin"],_digest(self.entries[:i]))
            p=chain.subject(identity=self.identity,head=head,transition_keys=self.transition_keys,
                checkpoint_keys=self.keys,previous_checkpoint_sha256=previous)
            env=self.f.sign(payload=p,domain=chain.DOMAIN)
            self.chain.append(env)
            previous=_digest(env)
        self.trusted=_digest(self.chain[1])

    def config(self,checkpoints=None,**changes):
        envs=self.chain if checkpoints is None else checkpoints
        args=dict(identity=self.identity,transition_keys=self.transition_keys,
            expected_transition_roster_sha256=chain.roster(self.transition_keys),
            checkpoint_keys=self.keys,expected_checkpoint_roster_sha256=chain.roster(self.keys),
            checkpoints=envs,expected_history_sha256=_digest(envs),
            expected_end_sha256=_digest(envs[-1]) if envs else chain.ZERO,
            minimum_sequence=2,trusted_checkpoint_sha256=self.trusted,
            reserved_names=(),reserved_public_keys=())
        args.update(changes)
        return args

    def verify(self,checkpoints=None,db=None,**changes):
        target=self.db if db is None else db
        result=chain.inspect(db=target,**self.config(checkpoints,**changes))
        self.assertFalse(target.in_transaction)
        return result

    def test_authentic_three_checkpoints(self):
        before=self.f.f.state()
        self.assertEqual(self.verify(),(True,"VERIFIED_HISTORICAL_CHECKPOINT_CHAIN_HOLD"))
        self.assertEqual(self.f.f.state(),before)

    def test_missing_checkpoint(self):
        self.assertEqual(self.verify(self.chain[:2]),(False,"CHECKPOINT_CHAIN_LENGTH_DIVERGENCE"))

    def test_extra_checkpoint(self):
        self.assertEqual(self.verify(self.chain+[self.chain[-1]]),(False,"CHECKPOINT_CHAIN_LENGTH_DIVERGENCE"))

    def test_swapped_checkpoints(self):
        self.assertFalse(self.verify([self.chain[1],self.chain[0],self.chain[2]])[0])

    def test_forged_historical_signature(self):
        envs=copy.deepcopy(self.chain)
        envs[0]["signatures"]["checkpoint-a"]=base64.urlsafe_b64encode(bytes(64)).decode().rstrip("=")
        self.assertFalse(self.verify(envs)[0])

    def test_missing_historical_signature(self):
        envs=copy.deepcopy(self.chain)
        del envs[1]["signatures"]["checkpoint-b"]
        self.assertFalse(self.verify(envs)[0])

    def resign_tail(self,index,**changes):
        envs=copy.deepcopy(self.chain)
        for i in range(index,len(envs)):
            payload=envs[i]["payload"]
            if i==index:
                payload.update(changes)
            else:
                payload["previous_checkpoint_sha256"]=_digest(envs[i-1])
            envs[i]=self.f.sign(payload=payload,domain=chain.DOMAIN)
        return envs

    def test_signed_conflicting_predecessor(self):
        self.assertFalse(self.verify(self.resign_tail(1,previous_checkpoint_sha256="f"*64))[0])

    def test_signed_conflicting_history(self):
        self.assertFalse(self.verify(self.resign_tail(1,history_sha256="f"*64))[0])

    def test_signed_conflicting_end(self):
        self.assertFalse(self.verify(self.resign_tail(1,end_sha256="f"*64))[0])

    def test_signed_conflicting_anchor(self):
        self.assertFalse(self.verify(self.resign_tail(1,anchor_sha256="f"*64))[0])

    def test_cross_domain_signature(self):
        envs=copy.deepcopy(self.chain)
        envs[-1]=self.f.sign(payload=envs[-1]["payload"],domain=b"OTHER\x00")
        self.assertFalse(self.verify(envs)[0])

    def test_wrong_chain_history_pin(self):
        self.assertEqual(self.verify(expected_history_sha256="f"*64),(False,"CHECKPOINT_CHAIN_ANCHOR_DIVERGENCE"))

    def test_wrong_chain_end_pin(self):
        self.assertEqual(self.verify(expected_end_sha256="f"*64),(False,"CHECKPOINT_CHAIN_ANCHOR_DIVERGENCE"))

    def test_wrong_trusted_checkpoint(self):
        self.assertEqual(self.verify(trusted_checkpoint_sha256="f"*64),(False,"CHECKPOINT_CHAIN_TRUSTED_PREFIX_DIVERGENCE"))

    def test_restored_backup(self):
        self.assertEqual(self.verify(self.chain[:1],db=self.f.backup),(False,"CHECKPOINT_CHAIN_ROLLBACK"))

    def test_exact_current_minimum(self):
        self.assertTrue(self.verify(minimum_sequence=3,trusted_checkpoint_sha256=_digest(self.chain[-1]))[0])

    def test_first_checkpoint_minimum(self):
        self.assertTrue(self.verify(minimum_sequence=1,trusted_checkpoint_sha256=_digest(self.chain[0]))[0])

    def test_invalid_minimum(self):
        for bad in (0,-1,258,True,2.0,"2"):
            self.assertEqual(self.verify(minimum_sequence=bad),(False,"INVALID_CHECKPOINT_CHAIN"))

    def test_wrong_roster_pin(self):
        self.assertEqual(self.verify(expected_checkpoint_roster_sha256="f"*64),
            (False,"CHECKPOINT_CHAIN_ROSTER_DIVERGENCE"))

    def test_witness_reuse(self):
        self.assertEqual(self.verify(reserved_names=("checkpoint-a",)),
            (False,"CHECKPOINT_CHAIN_WITNESS_REUSE"))
        self.assertEqual(self.verify(reserved_public_keys=(self.keys["checkpoint-b"],)),
            (False,"CHECKPOINT_CHAIN_WITNESS_REUSE"))

    def test_caller_transaction_preserved(self):
        self.db.execute("BEGIN")
        try:
            self.assertEqual(chain.inspect(db=self.db,**self.config()),(False,"INVALID_CHECKPOINT_CHAIN_RUNTIME"))
            self.assertTrue(chain.verify_in_transaction(db=self.db,**self.config())[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_execution_denied(self):
        self.assertFalse(chain.execution_permitted())
