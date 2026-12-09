"""Dual registry publication custody at the atomic admission boundary."""
import copy
import unittest
from unittest.mock import patch
import test_visitcard_v195_rotated_admission as fixture
import visitcard_v151_source_admission as admission
import visitcard_v228_publication_custody_registry as registry
import visitcard_v245_registry_publication_custody as custody
import visitcard_v224_publication_custody as other_domain
from visitcard_v74_trusted_time import _digest

class RegistryCustodyAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedAdmissionTests("test_two_rotations_admit")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.cfg=self.f.f.registry_publication_custody_config

    def unchanged(self):
        self.f.unchanged()
        self.assertTrue(registry.inspect(db=self.db,identity=self.f.s.identity,
            **self.f.f.publication_registry_config)[0])

    def test_authentic_three_generations_at_three_fences(self):
        with patch.object(admission,"verify_registry_publication_custody",
                wraps=admission.verify_registry_publication_custody) as verifier:
            self.assertEqual(self.f.verify(),
                (True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"))
            self.assertEqual(verifier.call_count,3)
            for call in verifier.call_args_list:
                self.assertEqual(len(call.kwargs["publication_config"]["receipts"]),3)
                self.assertEqual(len(call.kwargs["observer_a"]["signatures"]),2)
                self.assertEqual(len(call.kwargs["observer_b"]["signatures"]),2)
        self.assertEqual(self.f.f.r.f.f.counts(),(2,2,1))
        self.assertFalse(self.db.in_transaction)

    def deny(self,cfg,reason):
        self.assertEqual(self.f.verify(registry_publication_custody_config=cfg),(False,reason))
        self.unchanged()

    def test_missing_custody_configuration(self):
        self.deny(None,"REGISTRY_PUBLICATION_CUSTODY_REQUIRED")

    def test_missing_observer_b(self):
        cfg=dict(self.cfg)
        del cfg["observer_b"]
        self.deny(cfg,"REGISTRY_PUBLICATION_CUSTODY_REQUIRED")

    def test_wrong_observer_a_pin(self):
        self.deny(dict(self.cfg,expected_a_sha256="f"*64),"INVALID_REGISTRY_PUBLICATION_CUSTODY")

    def test_wrong_observer_b_pin(self):
        self.deny(dict(self.cfg,expected_b_sha256="f"*64),"INVALID_REGISTRY_PUBLICATION_CUSTODY")

    def test_wrong_roster_pin(self):
        self.deny(dict(self.cfg,expected_roster_a_sha256="f"*64),"REGISTRY_PUBLICATION_CUSTODY_ROSTER_DIVERGENCE")

    def damaged(self,observer,missing):
        cfg=copy.deepcopy(self.cfg)
        sig=cfg["observer_"+observer]["signatures"]
        a,b=list(sig)
        if missing:
            del sig[a]
        else:
            sig[a]=sig[b]
        cfg["expected_"+observer+"_sha256"]=_digest(cfg["observer_"+observer])
        self.deny(cfg,"INVALID_REGISTRY_PUBLICATION_CUSTODY")

    def test_forged_a(self):
        self.damaged("a",False)

    def test_forged_b(self):
        self.damaged("b",False)

    def test_missing_a_signature(self):
        self.damaged("a",True)

    def test_missing_b_signature(self):
        self.damaged("b",True)

    def conflict(self,field,value,domain=custody.DOMAIN_B):
        cfg=copy.deepcopy(self.cfg)
        payload=dict(cfg["observer_b"]["payload"])
        payload[field]=value
        cfg["observer_b"]=self.f.s.envelope(payload,domain,
            self.f.f.registry_publication_observer_private_b)
        cfg["expected_b_sha256"]=_digest(cfg["observer_b"])
        self.deny(cfg,"INVALID_REGISTRY_PUBLICATION_CUSTODY")

    def test_signed_conflicting_publication_history(self):
        self.conflict("publication_history_sha256","f"*64)

    def test_signed_conflicting_checkpoint_history(self):
        self.conflict("checkpoint_history_sha256","f"*64)

    def test_signed_conflicting_registry_history(self):
        self.conflict("history_sha256","f"*64)

    def test_signed_conflicting_succession(self):
        self.conflict("succession_history_sha256","f"*64)

    def test_signed_stale_count(self):
        self.conflict("count",2)

    def test_cross_domain_signature(self):
        self.conflict("count",3,custody.DOMAIN_A)

    def test_cross_authority_signature(self):
        self.conflict("count",3,other_domain.DOMAIN_B)

    def reuse(self,private,reason):
        group=self.f.f.registry_publication_observer_private_a
        group[next(iter(group))]=private
        self.f.build()
        self.assertEqual(self.f.verify(),(False,reason))
        self.unchanged()

    def test_shared_observer_key(self):
        self.reuse(next(iter(self.f.f.registry_publication_observer_private_b.values())),
            "REGISTRY_PUBLICATION_CUSTODY_WITNESS_REUSE")

    def test_historical_registry_checkpoint_key_reuse(self):
        self.reuse(next(iter(self.f.f.publication_registry_checkpoint_private.values())),
            "PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE")

    def test_intermediate_registry_checkpoint_key_reuse(self):
        self.reuse(next(iter(self.f.f.publication_registry_checkpoint_rotations[1].values())),
            "PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE")

    def test_current_registry_checkpoint_key_reuse(self):
        self.reuse(next(iter(self.f.f.publication_registry_checkpoint_rotations[2].values())),
            "PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE")

    def test_registry_publication_key_reuse(self):
        self.reuse(next(iter(self.f.f.registry_checkpoint_publication_private.values())),
            "REGISTRY_CHECKPOINT_PUBLICATION_WITNESS_REUSE")

    def test_previous_observer_key_reuse(self):
        self.reuse(next(iter(self.f.f.publication_observer_private_a.values())),
            "REGISTRY_PUBLICATION_CUSTODY_WITNESS_REUSE")

    def test_source_key_reuse(self):
        self.reuse(self.f.f.private["source-a"],"REGISTRY_PUBLICATION_CUSTODY_WITNESS_REUSE")

    def test_custody_mutation_during_replay(self):
        def replay(**kwargs):
            self.cfg["expected_a_sha256"]="f"*64
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_custody_mutation_after_journal(self):
        original=admission.append_evidence
        def append(*args,**kwargs):
            original(*args,**kwargs)
            self.cfg["observer_b"]["signatures"].clear()
        with patch.object(admission,"append_evidence",side_effect=append):
            self.assertEqual(self.f.verify(),
                (False,"TRANSACTION_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.unchanged()

    def test_execution_denied(self):
        self.assertFalse(admission.execution_permitted())
