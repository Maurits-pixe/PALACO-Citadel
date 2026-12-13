"""Historical signed checkpoints over authentic durable publication custody records."""
import copy
import sqlite3
import unittest
import test_visitcard_v229_publication_custody_registry as fixture
import visitcard_v233_publication_registry_checkpoint as checkpoint
import visitcard_v209_custody_checkpoint as other_domain
from visitcard_v173_state_transition import roster
from visitcard_v74_trusted_time import _digest

class PublicationRegistryCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.PublicationCustodyRegistryTests("test_authentic_three_generations")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.s=self.f.f.s
        self.private=self.s.generate("publication-registry-checkpoint")
        self.keys=self.s.public(self.private)
        self.f.append(0)
        self.backup=sqlite3.connect(":memory:")
        self.addCleanup(self.backup.close)
        self.db.backup(self.backup)
        self.f.append(1)
        self.f.append(2)
        self.history=self.f.history
        self.chain=[]
        previous=checkpoint.GENESIS
        for g in range(3):
            p=checkpoint.subject(identity=self.f.identity,marker_pin=self.f.marker,
                history=self.history[:g+1],previous_checkpoint_pin=previous,witness_keys=self.keys)
            env=self.s.envelope(p,checkpoint.DOMAIN,self.private)
            self.chain.append(env)
            previous=_digest(env)

    def args(self):
        return dict(identity=self.f.identity,marker_pin=self.f.marker,checkpoints=self.chain,
            expected_history_sha256=_digest(self.history),expected_end_sha256=self.history[-1]["entry_sha256"],
            expected_checkpoint_sha256=_digest(self.chain[-1]),
            trusted_checkpoint_sha256=_digest(self.chain[1]),minimum_count=2,
            witness_keys=self.keys,expected_roster_sha256=roster(self.keys),
            reserved_names=(),reserved_public_keys=())

    def verify(self,db=None,**changes):
        target=self.db if db is None else db
        result=checkpoint.inspect(db=target,**dict(self.args(),**changes))
        self.assertFalse(target.in_transaction)
        return result

    def test_authentic_three_generations(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_SIGNED_PUBLICATION_REGISTRY_CHECKPOINT_CHAIN_HOLD"))

    def test_genesis_anchor(self):
        self.assertTrue(self.verify(minimum_count=1,trusted_checkpoint_sha256=_digest(self.chain[0]))[0])

    def test_current_anchor(self):
        self.assertTrue(self.verify(minimum_count=3,trusted_checkpoint_sha256=_digest(self.chain[-1]))[0])

    def test_future_minimum(self):
        self.assertEqual(self.verify(minimum_count=4),(False,"PUBLICATION_REGISTRY_CHECKPOINT_ROLLBACK"))

    def test_boolean_minimum(self):
        self.assertEqual(self.verify(minimum_count=True),(False,"PUBLICATION_REGISTRY_CHECKPOINT_ROLLBACK"))

    def test_wrong_trusted_prefix(self):
        self.assertEqual(self.verify(trusted_checkpoint_sha256="f"*64),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_TRUSTED_PREFIX_DIVERGENCE"))

    def test_wrong_current_pin(self):
        self.assertEqual(self.verify(expected_checkpoint_sha256="f"*64),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_CURRENT_PIN_DIVERGENCE"))

    def test_wrong_history_pin(self):
        self.assertEqual(self.verify(expected_history_sha256="f"*64),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_REGISTRY_DIVERGENCE"))

    def test_wrong_end_pin(self):
        self.assertEqual(self.verify(expected_end_sha256="f"*64),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_REGISTRY_DIVERGENCE"))

    def test_wrong_roster_pin(self):
        self.assertEqual(self.verify(expected_roster_sha256="f"*64),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_ROSTER_DIVERGENCE"))

    def test_truncated_chain(self):
        self.assertEqual(self.verify(checkpoints=self.chain[:-1]),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_CHAIN_INVALID"))

    def test_forged_historical_signature(self):
        chain=copy.deepcopy(self.chain)
        signatures=chain[0]["signatures"]
        a,b=list(signatures)
        signatures[a]=signatures[b]
        self.assertEqual(self.verify(checkpoints=chain),(False,"INVALID_PUBLICATION_REGISTRY_CHECKPOINT"))

    def conflict(self,field,value,domain=checkpoint.DOMAIN):
        chain=copy.deepcopy(self.chain)
        p=dict(chain[-1]["payload"])
        p[field]=value
        chain[-1]=self.s.envelope(p,domain,self.private)
        self.assertEqual(self.verify(checkpoints=chain,expected_checkpoint_sha256=_digest(chain[-1])),
            (False,"INVALID_PUBLICATION_REGISTRY_CHECKPOINT"))

    def test_signed_conflicting_history(self):
        self.conflict("history_sha256","f"*64)

    def test_signed_conflicting_end(self):
        self.conflict("end_sha256","f"*64)

    def test_signed_conflicting_predecessor(self):
        self.conflict("previous_checkpoint_sha256","f"*64)

    def test_signed_conflicting_generation(self):
        self.conflict("generation",1)

    def test_signed_conflicting_identity(self):
        self.conflict("registry_identity","f"*64)

    def test_signed_conflicting_marker(self):
        self.conflict("marker_sha256","f"*64)

    def test_cross_domain_signature(self):
        self.conflict("generation",2,other_domain.DOMAIN)

    def test_reserved_name(self):
        self.assertEqual(self.verify(reserved_names=list(self.keys)),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_WITNESS_REUSE"))

    def test_reserved_key(self):
        self.assertEqual(self.verify(reserved_public_keys=list(self.keys.values())),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_WITNESS_REUSE"))

    def test_invalid_reserved_key(self):
        self.assertEqual(self.verify(reserved_public_keys=[b"short"]),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_RESERVED_ROSTER_INVALID"))

    def test_old_database_backup(self):
        self.assertEqual(self.verify(self.backup),(False,"PUBLICATION_REGISTRY_CHECKPOINT_ROLLBACK"))

    def test_caller_transaction_preserved(self):
        self.db.execute("BEGIN")
        try:
            self.assertTrue(checkpoint.verify_in_transaction(db=self.db,**self.args())[0])
            self.assertFalse(checkpoint.inspect(db=self.db,**self.args())[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_execution_permanently_denied(self):
        self.assertFalse(checkpoint.execution_permitted())
