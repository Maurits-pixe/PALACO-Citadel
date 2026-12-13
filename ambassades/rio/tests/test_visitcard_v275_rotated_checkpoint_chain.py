"""Rotated historical checkpoint chain integration regressions."""
import copy
import base64
import unittest
import visitcard_v274_rotated_checkpoint_chain as chain
import visitcard_v272_checkpoint_witness_succession as succession
import test_visitcard_v269_anchor_ledger_checkpoint as ledger_fixture
import test_visitcard_v273_checkpoint_witness_succession as signing_fixture
from visitcard_v74_trusted_time import _digest

class RotatedCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f=ledger_fixture.LedgerCheckpointTests("test_authentic_four_distinct_keys")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.identity=self.f.f.f.identity
        self.transition_keys=self.f.f.f.keys
        self.s=signing_fixture.CheckpointWitnessSuccessionTests()
        self.s.identity=self.identity
        self.s.genesis_pin=chain.EMPTY
        self.groups=[self.s.generate("rotated-"+str(i)) for i in range(3)]
        self.keys=[self.s.public(g) for g in self.groups]
        first=self.s.event(1,succession.GENESIS,self.groups[0],self.groups[1])
        second=self.s.event(2,_digest(first),self.groups[1],self.groups[2])
        self.history=[first,second]
        self.cfg=dict(initial_keys=self.keys[0],
            expected_initial_roster_sha256=chain.roster(self.keys[0]),
            history=self.history,previous_history=self.history[:1],
            expected_history_sha256=_digest(self.history),
            expected_previous_history_sha256=_digest(self.history[:1]),
            expected_current_roster_sha256=chain.roster(self.keys[2]))
        self.checkpoints=[]
        previous=chain.ZERO
        for i in range(1,4):
            head=(i,i,_digest(self.f.f.f.records[:i]),self.f.entries[i-1]["entry_pin"],_digest(self.f.entries[:i]))
            p=chain.subject(identity=self.identity,head=head,transition_keys=self.transition_keys,
                checkpoint_keys=self.keys[i-1],previous_checkpoint_sha256=previous,
                succession_prefix=self.history[:i-1])
            env=self.s.envelope(p,chain.DOMAIN,self.groups[i-1])
            self.checkpoints.append(env)
            previous=_digest(env)
        self.trusted=_digest(self.checkpoints[1])

    def config(self,checkpoints=None,**changes):
        envs=self.checkpoints if checkpoints is None else checkpoints
        args=dict(identity=self.identity,transition_keys=self.transition_keys,
            expected_transition_roster_sha256=chain.roster(self.transition_keys),
            succession_config=self.cfg,checkpoints=envs,
            expected_history_sha256=_digest(envs),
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

    def test_authentic_three_rotated_checkpoints(self):
        before=self.f.f.state()
        self.assertEqual(self.verify(),(True,"VERIFIED_HISTORICAL_ROTATED_CHECKPOINT_CHAIN_HOLD"))
        self.assertEqual(self.f.f.state(),before)

    def test_retired_signers_on_new_checkpoint(self):
        envs=copy.deepcopy(self.checkpoints)
        envs[-1]=self.s.envelope(envs[-1]["payload"],chain.DOMAIN,self.groups[0])
        self.assertFalse(self.verify(envs)[0])

    def test_future_signers_on_historical_checkpoint(self):
        envs=copy.deepcopy(self.checkpoints)
        envs[0]=self.s.envelope(envs[0]["payload"],chain.DOMAIN,self.groups[2])
        self.assertFalse(self.verify(envs)[0])

    def test_missing_historical_signature(self):
        envs=copy.deepcopy(self.checkpoints)
        del envs[0]["signatures"]["rotated-0-a"]
        self.assertFalse(self.verify(envs)[0])

    def test_cross_domain_checkpoint(self):
        envs=copy.deepcopy(self.checkpoints)
        envs[-1]=self.s.envelope(envs[-1]["payload"],succession.IN_DOMAIN,self.groups[2])
        self.assertFalse(self.verify(envs)[0])

    def test_signed_conflicting_succession_prefix(self):
        envs=copy.deepcopy(self.checkpoints)
        envs[-1]["payload"]["succession_history_sha256"]="f"*64
        envs[-1]=self.s.envelope(envs[-1]["payload"],chain.DOMAIN,self.groups[2])
        self.assertFalse(self.verify(envs)[0])

    def test_missing_rotation(self):
        cfg=dict(self.cfg,history=self.history[:1],expected_history_sha256=_digest(self.history[:1]),
            expected_current_roster_sha256=chain.roster(self.keys[1]))
        self.assertEqual(self.verify(succession_config=cfg),(False,"ROTATED_CHECKPOINT_CHAIN_GENERATION_DIVERGENCE"))

    def test_extra_rotation(self):
        extra=self.s.generate("extra")
        event=self.s.event(3,_digest(self.history[-1]),self.groups[-1],extra)
        history=self.history+[event]
        cfg=dict(self.cfg,history=history,expected_history_sha256=_digest(history),
            expected_current_roster_sha256=chain.roster(self.s.public(extra)))
        self.assertEqual(self.verify(succession_config=cfg),(False,"ROTATED_CHECKPOINT_CHAIN_GENERATION_DIVERGENCE"))

    def test_forged_rotation(self):
        history=copy.deepcopy(self.history)
        history[1]["incoming"]["signatures"]["rotated-2-a"]=base64.urlsafe_b64encode(bytes(64)).decode().rstrip("=")
        self.assertFalse(self.verify(succession_config=dict(self.cfg,history=history,
            expected_history_sha256=_digest(history)))[0])

    def test_signed_rotation_fork(self):
        alternative=self.s.generate("alternative")
        event=self.s.event(1,succession.GENESIS,self.groups[0],alternative)
        cfg=dict(self.cfg,history=[event],expected_history_sha256=_digest([event]),
            expected_current_roster_sha256=chain.roster(self.s.public(alternative)))
        self.assertEqual(self.verify(succession_config=cfg),
            (False,"ANCHOR_LEDGER_CHECKPOINT_SUCCESSION_PREFIX_DIVERGENCE"))

    def test_insufficient_trusted_rotation_prefix(self):
        cfg=dict(self.cfg,previous_history=[],expected_previous_history_sha256=_digest([]))
        self.assertEqual(self.verify(succession_config=cfg),(False,"ROTATED_CHECKPOINT_CHAIN_GENERATION_DIVERGENCE"))

    def test_reserved_historical_key(self):
        self.assertEqual(self.verify(reserved_public_keys=(self.keys[0]["rotated-0-a"],)),
            (False,"ANCHOR_LEDGER_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))

    def test_reserved_intermediate_name(self):
        self.assertEqual(self.verify(reserved_names=("rotated-1-a",)),
            (False,"ANCHOR_LEDGER_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))

    def test_transition_key_reuse_in_initial_roster(self):
        keys=dict(self.keys[0],**{"rotated-0-a":self.transition_keys["anchor-a"]})
        cfg=dict(self.cfg,initial_keys=keys,expected_initial_roster_sha256=chain.roster(keys))
        self.assertEqual(self.verify(succession_config=cfg),
            (False,"ANCHOR_LEDGER_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))

    def test_wrong_trusted_checkpoint(self):
        self.assertEqual(self.verify(trusted_checkpoint_sha256="f"*64),
            (False,"ROTATED_CHECKPOINT_CHAIN_TRUSTED_PREFIX_DIVERGENCE"))

    def test_wrong_chain_end(self):
        self.assertEqual(self.verify(expected_end_sha256="f"*64),
            (False,"ROTATED_CHECKPOINT_CHAIN_ANCHOR_DIVERGENCE"))

    def test_restored_backup(self):
        self.assertEqual(self.verify(self.checkpoints[:1],db=self.f.backup),
            (False,"ROTATED_CHECKPOINT_CHAIN_ROLLBACK"))

    def test_missing_succession_configuration(self):
        self.assertEqual(self.verify(succession_config=None),
            (False,"ROTATED_CHECKPOINT_CHAIN_SUCCESSION_REQUIRED"))

    def test_exact_current_minimum(self):
        cfg=dict(self.cfg,previous_history=self.history,expected_previous_history_sha256=_digest(self.history))
        self.assertTrue(self.verify(succession_config=cfg,minimum_sequence=3,
            trusted_checkpoint_sha256=_digest(self.checkpoints[-1]))[0])

    def test_execution_denied(self):
        self.assertFalse(chain.execution_permitted())
