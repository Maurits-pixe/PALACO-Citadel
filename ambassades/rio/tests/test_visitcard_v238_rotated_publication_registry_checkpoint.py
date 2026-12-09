"""Generation-specific historical checkpoint regression coverage."""
import copy
import sqlite3
import unittest
import test_visitcard_v229_publication_custody_registry as registry_fixture
import test_visitcard_v236_publication_registry_succession as signing
import visitcard_v237_rotated_publication_registry_checkpoint as checkpoint
import visitcard_v233_publication_registry_checkpoint as other_domain
from visitcard_v173_state_transition import roster
from visitcard_v74_trusted_time import _digest

class RotatedPublicationRegistryCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f=registry_fixture.PublicationCustodyRegistryTests("test_authentic_three_generations")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.s=signing.PublicationRegistrySuccessionTests("test_authentic_two_generation_succession")
        self.s.setUp()
        self.s.identity=self.f.identity
        self.s.marker=self.f.marker
        self.groups=[self.s.generate("registry-rotation-"+str(i)) for i in range(3)]
        first=self.s.event(1,checkpoint.GENESIS,self.groups[0],self.groups[1])
        second=self.s.event(2,_digest(first),self.groups[1],self.groups[2])
        self.lineage=[first,second]
        self.cfg=dict(initial_keys=self.s.public(self.groups[0]),
            expected_initial_roster_sha256=roster(self.s.public(self.groups[0])),
            history=self.lineage,previous_history=self.lineage[:1],
            expected_history_sha256=_digest(self.lineage),
            expected_previous_history_sha256=_digest(self.lineage[:1]),
            expected_current_roster_sha256=roster(self.s.public(self.groups[2])))
        self.f.append(0)
        self.backup=sqlite3.connect(":memory:")
        self.addCleanup(self.backup.close)
        self.db.backup(self.backup)
        self.f.append(1)
        self.f.append(2)
        self.history=self.f.history
        self.chain=self.sign_chain()

    def sign_chain(self):
        chain=[]
        previous=checkpoint.GENESIS
        for i,group in enumerate(self.groups):
            payload=checkpoint.subject(identity=self.f.identity,marker_pin=self.f.marker,
                history=self.history[:i+1],succession_prefix=self.lineage[:i],
                previous_checkpoint_pin=previous,witness_keys=self.s.public(group))
            env=self.s.envelope(payload,checkpoint.DOMAIN,group)
            chain.append(env)
            previous=_digest(env)
        return chain

    def args(self):
        return dict(identity=self.f.identity,marker_pin=self.f.marker,
            checkpoints=self.chain,succession_config=self.cfg,
            expected_history_sha256=_digest(self.history),
            expected_end_sha256=self.history[-1]["entry_sha256"],
            expected_checkpoint_sha256=_digest(self.chain[-1]),
            trusted_checkpoint_sha256=_digest(self.chain[1]),minimum_count=2,
            reserved_names=(),reserved_public_keys=())

    def verify(self,db=None,**changes):
        target=self.db if db is None else db
        result=checkpoint.inspect(db=target,**dict(self.args(),**changes))
        self.assertFalse(target.in_transaction)
        return result

    def test_authentic_three_generations(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_CHAIN_HOLD"))

    def test_genesis_anchor(self):
        self.assertTrue(self.verify(minimum_count=1,trusted_checkpoint_sha256=_digest(self.chain[0]))[0])

    def test_latest_anchor(self):
        cfg=dict(self.cfg,previous_history=self.lineage,
            expected_previous_history_sha256=_digest(self.lineage))
        self.assertTrue(self.verify(minimum_count=3,trusted_checkpoint_sha256=_digest(self.chain[2]),
            succession_config=cfg)[0])

    def test_retired_signers_cannot_sign_current(self):
        chain=copy.deepcopy(self.chain)
        chain[-1]=self.s.envelope(chain[-1]["payload"],checkpoint.DOMAIN,self.groups[0])
        self.assertFalse(self.verify(checkpoints=chain,expected_checkpoint_sha256=_digest(chain[-1]))[0])

    def test_current_signers_cannot_rewrite_genesis(self):
        chain=copy.deepcopy(self.chain)
        chain[0]=self.s.envelope(chain[0]["payload"],checkpoint.DOMAIN,self.groups[2])
        self.assertFalse(self.verify(checkpoints=chain)[0])

    def test_signed_conflicting_succession_binding(self):
        chain=copy.deepcopy(self.chain)
        p=dict(chain[-1]["payload"],succession_history_sha256="f"*64)
        chain[-1]=self.s.envelope(p,checkpoint.DOMAIN,self.groups[2])
        self.assertFalse(self.verify(checkpoints=chain,expected_checkpoint_sha256=_digest(chain[-1]))[0])

    def test_signed_wrong_predecessor(self):
        chain=copy.deepcopy(self.chain)
        p=dict(chain[-1]["payload"],previous_checkpoint_sha256="f"*64)
        chain[-1]=self.s.envelope(p,checkpoint.DOMAIN,self.groups[2])
        self.assertFalse(self.verify(checkpoints=chain,expected_checkpoint_sha256=_digest(chain[-1]))[0])

    def test_signed_wrong_history(self):
        chain=copy.deepcopy(self.chain)
        p=dict(chain[-1]["payload"],history_sha256="f"*64)
        chain[-1]=self.s.envelope(p,checkpoint.DOMAIN,self.groups[2])
        self.assertFalse(self.verify(checkpoints=chain,expected_checkpoint_sha256=_digest(chain[-1]))[0])

    def test_forged_historical_signature(self):
        chain=copy.deepcopy(self.chain)
        sig=chain[1]["signatures"]
        a,b=list(sig)
        sig[a]=sig[b]
        self.assertFalse(self.verify(checkpoints=chain)[0])

    def test_missing_checkpoint(self):
        self.assertEqual(self.verify(checkpoints=self.chain[:-1]),
            (False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_CHAIN_INVALID"))

    def test_wrong_current_pin(self):
        self.assertEqual(self.verify(expected_checkpoint_sha256="f"*64),
            (False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_CURRENT_PIN_DIVERGENCE"))

    def test_wrong_trusted_prefix(self):
        self.assertEqual(self.verify(trusted_checkpoint_sha256="f"*64),
            (False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_TRUSTED_PREFIX_DIVERGENCE"))

    def test_wrong_registry_end(self):
        self.assertEqual(self.verify(expected_end_sha256="f"*64),
            (False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_REGISTRY_DIVERGENCE"))

    def test_old_database_backup(self):
        self.assertEqual(self.verify(self.backup,checkpoints=self.chain[:1],
            expected_history_sha256=_digest(self.history[:1]),
            expected_end_sha256=self.history[0]["entry_sha256"],
            expected_checkpoint_sha256=_digest(self.chain[0])),
            (False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_ROLLBACK"))

    def test_insufficient_trusted_succession_prefix(self):
        cfg=dict(self.cfg,previous_history=[],expected_previous_history_sha256=_digest([]))
        self.assertEqual(self.verify(succession_config=cfg),
            (False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_GENERATION_DIVERGENCE"))

    def test_missing_rotation(self):
        cfg=dict(self.cfg,history=self.lineage[:1],
            expected_history_sha256=_digest(self.lineage[:1]),
            expected_current_roster_sha256=roster(self.s.public(self.groups[1])))
        self.assertEqual(self.verify(succession_config=cfg),
            (False,"ROTATED_PUBLICATION_REGISTRY_CHECKPOINT_GENERATION_DIVERGENCE"))

    def test_reserved_retired_key(self):
        key=next(iter(self.s.public(self.groups[0]).values()))
        self.assertEqual(self.verify(reserved_public_keys=[key]),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))

    def test_reserved_current_name(self):
        self.assertEqual(self.verify(reserved_names=list(self.groups[2])),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))

    def test_transaction_ownership(self):
        self.db.execute("BEGIN")
        try:
            self.assertTrue(checkpoint.verify_in_transaction(db=self.db,**self.args())[0])
            self.assertFalse(checkpoint.inspect(db=self.db,**self.args())[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_fixed_authority_domain_rejected(self):
        chain=copy.deepcopy(self.chain)
        chain[-1]=self.s.envelope(chain[-1]["payload"],other_domain.DOMAIN,self.groups[2])
        self.assertFalse(self.verify(checkpoints=chain,expected_checkpoint_sha256=_digest(chain[-1]))[0])

    def test_reserved_intermediate_key(self):
        key=next(iter(self.s.public(self.groups[1]).values()))
        self.assertEqual(self.verify(reserved_public_keys=[key]),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))

    def test_missing_succession_configuration(self):
        self.assertEqual(self.verify(succession_config=None),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_REQUIRED"))

    def test_signed_wrong_generation(self):
        chain=copy.deepcopy(self.chain)
        p=dict(chain[-1]["payload"],generation=1)
        chain[-1]=self.s.envelope(p,checkpoint.DOMAIN,self.groups[2])
        self.assertFalse(self.verify(checkpoints=chain,expected_checkpoint_sha256=_digest(chain[-1]))[0])

    def test_execution_denied(self):
        self.assertFalse(checkpoint.execution_permitted())
