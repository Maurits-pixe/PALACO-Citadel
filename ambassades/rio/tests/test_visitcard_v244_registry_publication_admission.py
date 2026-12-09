"""Independent registry checkpoint publication receipts at the atomic admission boundary."""
import copy
import unittest
from unittest.mock import patch
import test_visitcard_v195_rotated_admission as fixture
import visitcard_v151_source_admission as admission
import visitcard_v228_publication_custody_registry as registry
import visitcard_v241_registry_checkpoint_publication as publication
import visitcard_v220_checkpoint_publication as other_domain
from visitcard_v74_trusted_time import _digest

class RegistryPublicationAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedAdmissionTests("test_two_rotations_admit")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.cfg=self.f.f.registry_checkpoint_publication_config

    def unchanged(self):
        self.f.unchanged()
        self.assertTrue(registry.inspect(db=self.db,identity=self.f.s.identity,
            **self.f.f.publication_registry_config)[0])

    def test_authentic_three_generations_at_three_fences(self):
        with patch.object(admission,"verify_registry_checkpoint_publication",
                wraps=admission.verify_registry_checkpoint_publication) as verifier:
            self.assertEqual(self.f.verify(),
                (True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
            self.assertEqual(verifier.call_count,3)
            for call in verifier.call_args_list:
                self.assertEqual(len(call.kwargs["receipts"]),3)
                self.assertEqual(len(call.kwargs["checkpoint_config"]["succession_config"]["history"]),2)
        self.assertEqual(self.f.f.r.f.f.counts(),(2,2,1))
        self.assertFalse(self.db.in_transaction)

    def deny(self,cfg,reason):
        self.assertEqual(self.f.verify(registry_checkpoint_publication_config=cfg),(False,reason))
        self.unchanged()

    def test_missing_publication_configuration(self):
        self.deny(None,"REGISTRY_CHECKPOINT_PUBLICATION_REQUIRED")

    def test_truncated_receipts(self):
        self.deny(dict(self.cfg,receipts=self.cfg["receipts"][:-1]),
            "REGISTRY_CHECKPOINT_PUBLICATION_CHAIN_INVALID")

    def test_future_minimum(self):
        self.deny(dict(self.cfg,minimum_count=4),"REGISTRY_CHECKPOINT_PUBLICATION_ROLLBACK")

    def test_boolean_minimum(self):
        self.deny(dict(self.cfg,minimum_count=True),"REGISTRY_CHECKPOINT_PUBLICATION_ROLLBACK")

    def test_wrong_trusted_prefix(self):
        self.deny(dict(self.cfg,trusted_receipt_sha256="f"*64),
            "REGISTRY_CHECKPOINT_PUBLICATION_TRUSTED_PREFIX_DIVERGENCE")

    def test_wrong_history_pin(self):
        self.deny(dict(self.cfg,expected_receipts_sha256="f"*64),
            "REGISTRY_CHECKPOINT_PUBLICATION_HISTORY_DIVERGENCE")

    def test_wrong_roster_pin(self):
        self.deny(dict(self.cfg,expected_publication_roster_sha256="f"*64),
            "REGISTRY_CHECKPOINT_PUBLICATION_ROSTER_DIVERGENCE")

    def test_forged_historical_signature(self):
        cfg=copy.deepcopy(self.cfg)
        sig=cfg["receipts"][0]["signatures"]
        a,b=list(sig)
        sig[a]=sig[b]
        cfg["expected_receipts_sha256"]=_digest(cfg["receipts"])
        self.deny(cfg,"INVALID_REGISTRY_CHECKPOINT_PUBLICATION")

    def conflict(self,field,value,domain=publication.DOMAIN):
        cfg=copy.deepcopy(self.cfg)
        payload=dict(cfg["receipts"][-1]["payload"])
        payload[field]=value
        cfg["receipts"][-1]=self.f.s.envelope(payload,domain,
            self.f.f.registry_checkpoint_publication_private)
        cfg["expected_receipts_sha256"]=_digest(cfg["receipts"])
        self.deny(cfg,"INVALID_REGISTRY_CHECKPOINT_PUBLICATION")

    def test_authentically_signed_conflicting_checkpoint(self):
        self.conflict("checkpoint_sha256","f"*64)

    def test_authentically_signed_conflicting_history(self):
        self.conflict("history_sha256","f"*64)

    def test_authentically_signed_conflicting_succession(self):
        self.conflict("succession_history_sha256","f"*64)

    def test_authentically_signed_conflicting_predecessor(self):
        self.conflict("previous_receipt_sha256","f"*64)

    def test_cross_authority_signature(self):
        self.conflict("generation",2,other_domain.DOMAIN)

    def reuse(self,private,reason):
        group=self.f.f.registry_checkpoint_publication_private
        group[next(iter(group))]=private
        self.f.build()
        self.assertEqual(self.f.verify(),(False,reason))
        self.unchanged()

    def test_historical_registry_checkpoint_key_reuse(self):
        self.reuse(next(iter(self.f.f.publication_registry_checkpoint_private.values())),
            "PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE")

    def test_intermediate_registry_checkpoint_key_reuse(self):
        self.reuse(next(iter(self.f.f.publication_registry_checkpoint_rotations[1].values())),
            "PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE")

    def test_current_registry_checkpoint_key_reuse(self):
        self.reuse(next(iter(self.f.f.publication_registry_checkpoint_rotations[2].values())),
            "PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE")

    def test_publication_observer_key_reuse(self):
        self.reuse(next(iter(self.f.f.publication_observer_private_a.values())),
            "REGISTRY_CHECKPOINT_PUBLICATION_WITNESS_REUSE")

    def test_source_key_reuse(self):
        self.reuse(self.f.f.private["source-a"],"REGISTRY_CHECKPOINT_PUBLICATION_WITNESS_REUSE")

    def test_receipt_mutation_during_replay(self):
        def replay(**kwargs):
            self.cfg["expected_receipts_sha256"]="f"*64
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_receipt_mutation_after_journal(self):
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            self.cfg["receipts"].pop()
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.f.verify(),
                (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_execution_denied(self):
        self.assertFalse(admission.execution_permitted())
