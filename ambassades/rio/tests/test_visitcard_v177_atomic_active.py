"""Full local admission transaction; historical replay remains isolated."""
import unittest
import copy
import test_visitcard_v176_active_chain as fixture
import visitcard_v132_publication_ack as ack
import visitcard_v171_external_activation_state as state
import visitcard_v173_state_transition as transition
from visitcard_v74_trusted_time import _digest

class AtomicActiveTests(unittest.TestCase):
    def setUp(self):
        self.chain=fixture.ActiveChainTests("test_authentic_eight_witness_chain")
        self.addCleanup(self.chain.doCleanups)
        self.chain.setUp()
        self.c=self.chain
        self.source=self.c.f.f
        self.admission=self.source.r.f.f
        self.base=self.admission.base
        self.db=self.c.db
        self.previous_hw=self.admission.f.highwater
        self.history=self.previous_hw["history"]+[{
            "sequence":2,"challenge":self.base.f.args["challenge"],
            "receipt_sha256":_digest(self.base.f.args["receipt"])}]
        self.hw=self.base.checkpoint(self.history,self.previous_hw["history"])
        self.c.highwater=self.hw["pinned_checkpoint_sha256"]
        self.c.sign_chain()
        recovery=dict(identity=self.c.identity,
            prior_checkpoint_sha256=self.previous_hw["pinned_checkpoint_sha256"],
            previous_history=self.previous_hw["history"],next_history=self.history)
        import visitcard_v130_publication_outbox as outbox
        envelope=self.c.envelope(ack.subject(outbox.request(**recovery),
            self.hw["pinned_checkpoint_sha256"]),ack.DOMAIN,self.admission.f.private)
        self.assertTrue(ack.acknowledge(db=self.db,highwater=self.hw,ack=envelope,
            ack_keys=self.admission.f.keys,pinned_ack_sha256=_digest(envelope),**recovery)[0])
        self.publication=dict(self.admission.admission,
            pinned_receipt_history_sha256=_digest([self.admission.f.pin,_digest(envelope)]),
            checkpoint_pins=self.admission.admission["checkpoint_pins"]+[self.hw["pinned_checkpoint_sha256"]])
        self.base.f.args["challenge"]="9"*64
        self.base.f.sign()
        self.external=dict(external_state=self.c.current,
            expected_state_sha256=_digest(self.c.current),state_keys=self.c.state_keys)
        self.transition=dict(previous=self.c.previous,expected_previous_sha256=_digest(self.c.previous),
            transition=self.c.proof,expected_transition_sha256=_digest(self.c.proof),
            transition_keys=self.c.transition_keys)

    def verify(self,**changes):
        args=dict(db=self.db,highwater=self.hw,publication_admission=self.publication,
            evidence_checkpoint=self.c.cp,activation_config=self.c.ac,
            external_state_config=self.external,transition_config=self.transition)
        args.update(changes)
        return self.source.verify(**args)

    def counts(self):
        return tuple(self.db.execute("SELECT count(*) FROM main."+table).fetchone()[0]
            for table in ("rio_v124_consumed","rio_v130_publications","rio_v132_ack","rio_v163_evidence"))

    def unchanged(self):
        self.assertEqual(self.counts(),(2,2,2,1))
        self.assertFalse(self.db.in_transaction)

    def test_active_atomic_commit(self):
        self.assertEqual(self.verify(),(True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
        self.assertEqual(self.counts(),(3,3,2,2))
        self.assertFalse(self.db.in_transaction)

    def test_missing_transition_rolls_back(self):
        self.assertEqual(self.verify(transition_config=None),(False,"MONOTONIC_STATE_TRANSITION_REQUIRED"))
        self.unchanged()

    def test_highwater_signature_forgery(self):
        hw=copy.deepcopy(self.hw)
        hw["checkpoint"]["signatures"]["hw-a"]=hw["checkpoint"]["signatures"]["hw-b"]
        self.assertFalse(self.verify(highwater=hw)[0])
        self.unchanged()

    def test_transition_mutation_during_replay(self):
        def replay(**kwargs):
            self.transition["expected_transition_sha256"]="0"*64
            return True,"TEST_REPLAY"
        self.assertEqual(self.verify(side_effect=replay),(False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_journal_insert_failure_rolls_back(self):
        self.db.execute("CREATE TRIGGER reject_active_evidence BEFORE INSERT ON rio_v163_evidence BEGIN SELECT RAISE(ABORT,'test failure'); END")
        self.db.commit()
        self.assertFalse(self.verify()[0])
        self.unchanged()

    def test_old_bootstrap_rejected(self):
        self.assertFalse(self.verify(external_state_config=self.source.external_state_config,
            activation_config=None,evidence_checkpoint=None,transition_config=None)[0])
        self.unchanged()
