"""Dual observer custody over authentic rotated checkpoint publication."""
import copy
import unittest
from unittest.mock import patch
import test_visitcard_v242_registry_checkpoint_publication as fixture
import visitcard_v245_registry_publication_custody as custody
import visitcard_v224_publication_custody as other_domain
from visitcard_v173_state_transition import roster
from visitcard_v74_trusted_time import _digest

class RegistryPublicationCustodyTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RegistryCheckpointPublicationTests("test_authentic_three_generation_publication")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.s=self.f.s
        self.a=self.s.generate("publication-observer-a")
        self.b=self.s.generate("publication-observer-b")
        self.pub={k:v for k,v in self.f.args().items()
            if k not in ("identity","marker_pin","reserved_names","reserved_public_keys")}
        self.sign()

    def sign(self):
        self.keys_a=self.s.public(self.a)
        self.keys_b=self.s.public(self.b)
        self.env_a=self.envelope("A",self.a,custody.DOMAIN_A)
        self.env_b=self.envelope("B",self.b,custody.DOMAIN_B)

    def envelope(self,observer,private,domain,**changes):
        p=custody.subject(identity=self.f.f.f.identity,marker_pin=self.f.f.f.marker,
            receipts=self.pub["receipts"],checkpoints=self.pub["checkpoint_config"]["checkpoints"],
            observer=observer,observer_keys=self.s.public(private))
        p.update(changes)
        return self.s.envelope(p,domain,private)

    def args(self):
        return dict(identity=self.f.f.f.identity,marker_pin=self.f.f.f.marker,
            publication_config=self.pub,observer_a=self.env_a,observer_b=self.env_b,
            expected_a_sha256=_digest(self.env_a),expected_b_sha256=_digest(self.env_b),
            keys_a=self.keys_a,keys_b=self.keys_b,expected_roster_a_sha256=roster(self.keys_a),
            expected_roster_b_sha256=roster(self.keys_b),reserved_names=(),reserved_public_keys=())

    def verify(self,db=None,**changes):
        target=self.db if db is None else db
        result=custody.inspect(db=target,**dict(self.args(),**changes))
        self.assertFalse(target.in_transaction)
        return result

    def test_authentic_four_observer_signatures(self):
        with patch.object(custody,"verify_envelope",wraps=custody.verify_envelope) as verifier:
            self.assertEqual(self.verify(),(True,"VERIFIED_DUAL_REGISTRY_PUBLICATION_CUSTODY_INFORMATIONAL_HOLD"))
            self.assertEqual(verifier.call_count,2)
            for call in verifier.call_args_list:
                self.assertEqual(len(call.args[0]["signatures"]),2)

    def conflicting(self,field,value):
        env=self.envelope("B",self.b,custody.DOMAIN_B,**{field:value})
        self.assertEqual(self.verify(observer_b=env,expected_b_sha256=_digest(env)),
            (False,"INVALID_REGISTRY_PUBLICATION_CUSTODY"))

    def test_signed_conflicting_publication_history(self):
        self.conflicting("publication_history_sha256","f"*64)

    def test_signed_conflicting_publication_end(self):
        self.conflicting("publication_end_sha256","f"*64)

    def test_signed_conflicting_checkpoint_history(self):
        self.conflicting("checkpoint_history_sha256","f"*64)

    def test_signed_conflicting_checkpoint_end(self):
        self.conflicting("checkpoint_end_sha256","f"*64)

    def test_signed_conflicting_registry_history(self):
        self.conflicting("history_sha256","f"*64)

    def test_signed_conflicting_registry_end(self):
        self.conflicting("end_sha256","f"*64)

    def test_signed_conflicting_succession(self):
        self.conflicting("succession_history_sha256","f"*64)

    def test_signed_stale_count(self):
        self.conflicting("count",2)

    def test_signed_wrong_identity(self):
        self.conflicting("registry_identity","f"*64)

    def test_signed_wrong_marker(self):
        self.conflicting("marker_sha256","f"*64)

    def test_cross_domain_signature(self):
        env=self.envelope("B",self.b,custody.DOMAIN_A)
        self.assertEqual(self.verify(observer_b=env,expected_b_sha256=_digest(env)),
            (False,"INVALID_REGISTRY_PUBLICATION_CUSTODY"))

    def test_forged_signature(self):
        env=copy.deepcopy(self.env_a)
        sig=env["signatures"]
        a,b=list(sig)
        sig[a]=sig[b]
        self.assertEqual(self.verify(observer_a=env,expected_a_sha256=_digest(env)),
            (False,"INVALID_REGISTRY_PUBLICATION_CUSTODY"))

    def test_wrong_observer_pin(self):
        self.assertEqual(self.verify(expected_b_sha256="f"*64),(False,"INVALID_REGISTRY_PUBLICATION_CUSTODY"))

    def test_wrong_roster_pin(self):
        self.assertEqual(self.verify(expected_roster_a_sha256="f"*64),
            (False,"REGISTRY_PUBLICATION_CUSTODY_ROSTER_DIVERGENCE"))

    def test_shared_key_under_distinct_names(self):
        self.b[next(iter(self.b))]=next(iter(self.a.values()))
        self.sign()
        self.assertEqual(self.verify(),(False,"REGISTRY_PUBLICATION_CUSTODY_WITNESS_REUSE"))

    def test_shared_name_under_distinct_keys(self):
        self.b[next(iter(self.a))]=self.b.pop(next(iter(self.b)))
        self.sign()
        self.assertEqual(self.verify(),(False,"REGISTRY_PUBLICATION_CUSTODY_WITNESS_REUSE"))

    def test_reserved_name(self):
        self.assertEqual(self.verify(reserved_names=list(self.a)),(False,"REGISTRY_PUBLICATION_CUSTODY_WITNESS_REUSE"))

    def test_reserved_key(self):
        self.assertEqual(self.verify(reserved_public_keys=list(self.keys_b.values())),
            (False,"REGISTRY_PUBLICATION_CUSTODY_WITNESS_REUSE"))

    def test_invalid_reserved_key(self):
        self.assertEqual(self.verify(reserved_public_keys=[b"short"]),
            (False,"REGISTRY_PUBLICATION_CUSTODY_RESERVED_ROSTER_INVALID"))

    def reuse(self,private,reason):
        self.a[next(iter(self.a))]=next(iter(private.values()))
        self.sign()
        self.assertEqual(self.verify(),(False,reason))

    def test_publication_key_reuse(self):
        self.reuse(self.f.private,"REGISTRY_CHECKPOINT_PUBLICATION_WITNESS_REUSE")

    def test_retired_checkpoint_key_reuse(self):
        self.reuse(self.f.f.groups[0],"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE")

    def test_current_checkpoint_key_reuse(self):
        self.reuse(self.f.f.groups[2],"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE")

    def test_database_backup_rollback(self):
        self.assertEqual(self.verify(self.f.f.backup),(False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_ROLLBACK"))

    def test_missing_publication_configuration(self):
        self.assertEqual(self.verify(publication_config={}),(False,"REGISTRY_PUBLICATION_CUSTODY_SOURCE_REQUIRED"))

    def test_caller_transaction_preserved(self):
        self.db.execute("BEGIN")
        try:
            self.assertTrue(custody.verify_in_transaction(db=self.db,**self.args())[0])
            self.assertFalse(custody.inspect(db=self.db,**self.args())[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_intermediate_checkpoint_key_reuse(self):
        self.reuse(self.f.f.groups[1],"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE")

    def test_previous_custody_authority_domain_rejected(self):
        env=self.envelope("B",self.b,other_domain.DOMAIN_B)
        self.assertEqual(self.verify(observer_b=env,expected_b_sha256=_digest(env)),
            (False,"INVALID_REGISTRY_PUBLICATION_CUSTODY"))

    def test_missing_observer_a_signature(self):
        env=copy.deepcopy(self.env_a)
        del env["signatures"][next(iter(env["signatures"]))]
        self.assertEqual(self.verify(observer_a=env,expected_a_sha256=_digest(env)),
            (False,"INVALID_REGISTRY_PUBLICATION_CUSTODY"))

    def test_missing_observer_b_signature(self):
        env=copy.deepcopy(self.env_b)
        del env["signatures"][next(iter(env["signatures"]))]
        self.assertEqual(self.verify(observer_b=env,expected_b_sha256=_digest(env)),
            (False,"INVALID_REGISTRY_PUBLICATION_CUSTODY"))

    def test_execution_permanently_denied(self):
        self.assertFalse(custody.execution_permitted())
