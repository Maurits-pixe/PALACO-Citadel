"""Independent publication receipts over authentic rotated custody checkpoints."""
import copy
import unittest
import test_visitcard_v238_rotated_publication_registry_checkpoint as fixture
import visitcard_v241_registry_checkpoint_publication as publication
import visitcard_v220_checkpoint_publication as other_domain
from visitcard_v173_state_transition import roster
from visitcard_v74_trusted_time import _digest

class RegistryCheckpointPublicationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedPublicationRegistryCheckpointTests("test_authentic_three_generations")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.s=self.f.s
        self.private=self.s.generate("checkpoint-publication")
        self.keys=self.s.public(self.private)
        self.cp={k:v for k,v in self.f.args().items()
            if k not in ("identity","marker_pin","reserved_names","reserved_public_keys")}
        self.receipts=self.sign_chain()

    def sign_chain(self):
        receipts=[]
        previous=publication.GENESIS
        for g,cp in enumerate(self.cp["checkpoints"]):
            p=publication.subject(identity=self.f.f.identity,marker_pin=self.f.f.marker,
                generation=g,checkpoint=cp,previous_receipt_pin=previous,
                publication_keys=self.keys)
            env=self.s.envelope(p,publication.DOMAIN,self.private)
            receipts.append(env)
            previous=_digest(env)
        return receipts

    def args(self):
        return dict(identity=self.f.f.identity,marker_pin=self.f.f.marker,
            checkpoint_config=self.cp,receipts=self.receipts,
            expected_receipts_sha256=_digest(self.receipts),
            trusted_receipt_sha256=_digest(self.receipts[1]),minimum_count=2,
            publication_keys=self.keys,expected_publication_roster_sha256=roster(self.keys),
            reserved_names=(),reserved_public_keys=())

    def verify(self,db=None,**changes):
        target=self.db if db is None else db
        result=publication.inspect(db=target,**dict(self.args(),**changes))
        self.assertFalse(target.in_transaction)
        return result

    def test_authentic_three_generation_publication(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_REGISTRY_CHECKPOINT_PUBLICATION_INFORMATIONAL_HOLD"))

    def test_latest_trusted_receipt(self):
        self.assertTrue(self.verify(minimum_count=3,trusted_receipt_sha256=_digest(self.receipts[-1]))[0])

    def test_publication_minimum_below_checkpoint_minimum(self):
        self.assertEqual(self.verify(minimum_count=1,trusted_receipt_sha256=_digest(self.receipts[0])),
            (False,"REGISTRY_CHECKPOINT_PUBLICATION_ROLLBACK"))

    def test_publication_minimum_above_current_count(self):
        self.assertEqual(self.verify(minimum_count=4),(False,"REGISTRY_CHECKPOINT_PUBLICATION_ROLLBACK"))

    def test_boolean_minimum_denied(self):
        self.assertEqual(self.verify(minimum_count=True),(False,"REGISTRY_CHECKPOINT_PUBLICATION_ROLLBACK"))

    def test_wrong_trusted_receipt(self):
        self.assertEqual(self.verify(trusted_receipt_sha256="f"*64),
            (False,"REGISTRY_CHECKPOINT_PUBLICATION_TRUSTED_PREFIX_DIVERGENCE"))

    def test_wrong_history_pin(self):
        self.assertEqual(self.verify(expected_receipts_sha256="f"*64),
            (False,"REGISTRY_CHECKPOINT_PUBLICATION_HISTORY_DIVERGENCE"))

    def test_wrong_roster_pin(self):
        self.assertEqual(self.verify(expected_publication_roster_sha256="f"*64),
            (False,"REGISTRY_CHECKPOINT_PUBLICATION_ROSTER_DIVERGENCE"))

    def test_missing_receipt(self):
        self.assertEqual(self.verify(receipts=self.receipts[:-1]),
            (False,"REGISTRY_CHECKPOINT_PUBLICATION_CHAIN_INVALID"))

    def test_forged_historical_signature(self):
        receipts=copy.deepcopy(self.receipts)
        sig=receipts[0]["signatures"]
        a,b=list(sig)
        sig[a]=sig[b]
        self.assertEqual(self.verify(receipts=receipts,expected_receipts_sha256=_digest(receipts)),
            (False,"INVALID_REGISTRY_CHECKPOINT_PUBLICATION"))

    def conflicting(self,field):
        receipts=copy.deepcopy(self.receipts)
        payload=dict(receipts[-1]["payload"])
        payload[field]="f"*64
        receipts[-1]=self.s.envelope(payload,publication.DOMAIN,self.private)
        self.assertEqual(self.verify(receipts=receipts,expected_receipts_sha256=_digest(receipts)),
            (False,"INVALID_REGISTRY_CHECKPOINT_PUBLICATION"))

    def test_signed_conflicting_checkpoint(self):
        self.conflicting("checkpoint_sha256")

    def test_signed_conflicting_history(self):
        self.conflicting("history_sha256")

    def test_signed_conflicting_succession(self):
        self.conflicting("succession_history_sha256")

    def test_signed_conflicting_end(self):
        self.conflicting("end_sha256")

    def test_signed_wrong_predecessor(self):
        self.conflicting("previous_receipt_sha256")

    def test_reserved_publication_name(self):
        self.assertEqual(self.verify(reserved_names=list(self.keys)),
            (False,"REGISTRY_CHECKPOINT_PUBLICATION_WITNESS_REUSE"))

    def test_reserved_publication_key(self):
        self.assertEqual(self.verify(reserved_public_keys=list(self.keys.values())),
            (False,"REGISTRY_CHECKPOINT_PUBLICATION_WITNESS_REUSE"))

    def test_retired_checkpoint_key_under_new_name(self):
        self.private["checkpoint-publication-a"]=next(iter(self.f.groups[0].values()))
        self.keys=self.s.public(self.private)
        self.receipts=self.sign_chain()
        self.assertEqual(self.verify(),(False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))

    def test_current_checkpoint_key_under_new_name(self):
        self.private["checkpoint-publication-a"]=next(iter(self.f.groups[2].values()))
        self.keys=self.s.public(self.private)
        self.receipts=self.sign_chain()
        self.assertEqual(self.verify(),(False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))

    def test_old_database_backup(self):
        self.assertEqual(self.verify(self.f.backup),
            (False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_ROLLBACK"))

    def test_missing_source_configuration(self):
        self.assertEqual(self.verify(checkpoint_config={}),
            (False,"REGISTRY_CHECKPOINT_PUBLICATION_SOURCE_REQUIRED"))

    def test_transaction_ownership(self):
        self.db.execute("BEGIN")
        try:
            self.assertTrue(publication.verify_in_transaction(db=self.db,**self.args())[0])
            self.assertFalse(publication.inspect(db=self.db,**self.args())[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_intermediate_checkpoint_key_under_new_name(self):
        self.private["checkpoint-publication-a"]=next(iter(self.f.groups[1].values()))
        self.keys=self.s.public(self.private)
        self.receipts=self.sign_chain()
        self.assertEqual(self.verify(),(False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))

    def test_previous_publication_authority_domain_rejected(self):
        receipts=copy.deepcopy(self.receipts)
        receipts[-1]=self.s.envelope(receipts[-1]["payload"],other_domain.DOMAIN,self.private)
        self.assertEqual(self.verify(receipts=receipts,expected_receipts_sha256=_digest(receipts)),
            (False,"INVALID_REGISTRY_CHECKPOINT_PUBLICATION"))

    def test_signed_wrong_generation(self):
        receipts=copy.deepcopy(self.receipts)
        p=dict(receipts[-1]["payload"],generation=1)
        receipts[-1]=self.s.envelope(p,publication.DOMAIN,self.private)
        self.assertEqual(self.verify(receipts=receipts,expected_receipts_sha256=_digest(receipts)),
            (False,"INVALID_REGISTRY_CHECKPOINT_PUBLICATION"))

    def test_execution_denied(self):
        self.assertFalse(publication.execution_permitted())
