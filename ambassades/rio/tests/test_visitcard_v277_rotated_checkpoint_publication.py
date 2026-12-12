"""Independent rotated publication chain integration regressions."""
import base64
import copy
import unittest
import visitcard_v276_rotated_checkpoint_publication as pub
import visitcard_v274_rotated_checkpoint_chain as chain
import test_visitcard_v275_rotated_checkpoint_chain as fixture
from visitcard_v74_trusted_time import _digest

class RotatedPublicationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedCheckpointTests("test_authentic_three_rotated_checkpoints")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.private=self.f.s.generate("publication")
        self.keys=self.f.s.public(self.private)
        self.source=self.f.config()
        for field in ("identity","transition_keys","expected_transition_roster_sha256",
                      "reserved_names","reserved_public_keys"):
            del self.source[field]
        self.receipts=[]
        previous=pub.ZERO
        for i,cp in enumerate(self.f.checkpoints,1):
            p=pub.subject(identity=self.f.identity,sequence=i,checkpoint=cp,
                previous_receipt_sha256=previous,publication_keys=self.keys)
            env=self.f.s.envelope(p,pub.DOMAIN,self.private)
            self.receipts.append(env)
            previous=_digest(env)
        self.trusted=_digest(self.receipts[1])

    def config(self,receipts=None,**changes):
        envs=self.receipts if receipts is None else receipts
        args=dict(identity=self.f.identity,transition_keys=self.f.transition_keys,
            expected_transition_roster_sha256=pub.roster(self.f.transition_keys),
            checkpoint_config=self.source,receipts=envs,
            expected_receipts_sha256=_digest(envs),
            expected_end_receipt_sha256=_digest(envs[-1]) if envs else pub.ZERO,
            minimum_sequence=2,trusted_receipt_sha256=self.trusted,
            publication_keys=self.keys,expected_publication_roster_sha256=pub.roster(self.keys),
            reserved_names=(),reserved_public_keys=())
        args.update(changes)
        return args

    def verify(self,receipts=None,db=None,**changes):
        target=self.db if db is None else db
        result=pub.inspect(db=target,**self.config(receipts,**changes))
        self.assertFalse(target.in_transaction)
        return result

    def test_authentic_three_publication_receipts(self):
        before=self.f.f.f.state()
        self.assertEqual(self.verify(),(True,"VERIFIED_ROTATED_CHECKPOINT_PUBLICATION_INFORMATIONAL_HOLD"))
        self.assertEqual(self.f.f.f.state(),before)

    def test_missing_receipt(self):
        self.assertEqual(self.verify(self.receipts[:2]),(False,"ROTATED_PUBLICATION_LENGTH_DIVERGENCE"))

    def test_extra_receipt(self):
        self.assertEqual(self.verify(self.receipts+[self.receipts[-1]]),
            (False,"ROTATED_PUBLICATION_LENGTH_DIVERGENCE"))

    def test_swapped_receipts(self):
        self.assertFalse(self.verify([self.receipts[1],self.receipts[0],self.receipts[2]])[0])

    def test_forged_historical_signature(self):
        envs=copy.deepcopy(self.receipts)
        envs[0]["signatures"]["publication-a"]=base64.urlsafe_b64encode(bytes(64)).decode().rstrip("=")
        self.assertFalse(self.verify(envs)[0])

    def test_missing_historical_signature(self):
        envs=copy.deepcopy(self.receipts)
        del envs[1]["signatures"]["publication-b"]
        self.assertFalse(self.verify(envs)[0])

    def test_cross_domain_signature(self):
        envs=copy.deepcopy(self.receipts)
        envs[-1]=self.f.s.envelope(envs[-1]["payload"],chain.DOMAIN,self.private)
        self.assertFalse(self.verify(envs)[0])

    def resign_tail(self,index,**changes):
        envs=copy.deepcopy(self.receipts)
        for i in range(index,len(envs)):
            p=envs[i]["payload"]
            if i==index:
                p.update(changes)
            else:
                p["previous_receipt_sha256"]=_digest(envs[i-1])
            envs[i]=self.f.s.envelope(p,pub.DOMAIN,self.private)
        return envs

    def test_signed_conflicting_predecessor(self):
        self.assertFalse(self.verify(self.resign_tail(1,previous_receipt_sha256="f"*64))[0])

    def test_signed_conflicting_checkpoint(self):
        self.assertFalse(self.verify(self.resign_tail(1,checkpoint_sha256="f"*64))[0])

    def test_signed_conflicting_succession(self):
        self.assertFalse(self.verify(self.resign_tail(1,succession_history_sha256="f"*64))[0])

    def test_signed_conflicting_anchor(self):
        self.assertFalse(self.verify(self.resign_tail(1,anchor_sha256="f"*64))[0])

    def test_historical_checkpoint_key_reuse(self):
        for historical in self.f.keys:
            with self.subTest(roster=historical):
                keys=dict(self.keys,**{"publication-a":next(iter(historical.values()))})
                self.assertEqual(self.verify(publication_keys=keys,
                    expected_publication_roster_sha256=pub.roster(keys)),
                    (False,"ANCHOR_LEDGER_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))

    def test_historical_checkpoint_name_reuse(self):
        keys={"rotated-0-a":self.keys["publication-a"],"publication-b":self.keys["publication-b"]}
        self.assertEqual(self.verify(publication_keys=keys,expected_publication_roster_sha256=pub.roster(keys)),
            (False,"ANCHOR_LEDGER_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))

    def test_transition_key_reuse(self):
        keys=dict(self.keys,**{"publication-a":next(iter(self.f.transition_keys.values()))})
        self.assertEqual(self.verify(publication_keys=keys,expected_publication_roster_sha256=pub.roster(keys)),
            (False,"ROTATED_PUBLICATION_WITNESS_REUSE"))

    def test_reserved_publication_name_and_key(self):
        self.assertEqual(self.verify(reserved_names=("publication-a",)),(False,"ROTATED_PUBLICATION_WITNESS_REUSE"))
        self.assertEqual(self.verify(reserved_public_keys=(self.keys["publication-b"],)),
            (False,"ROTATED_PUBLICATION_WITNESS_REUSE"))

    def test_wrong_roster_pin(self):
        self.assertEqual(self.verify(expected_publication_roster_sha256="f"*64),
            (False,"ROTATED_PUBLICATION_ROSTER_DIVERGENCE"))

    def test_wrong_history_pin(self):
        self.assertEqual(self.verify(expected_receipts_sha256="f"*64),(False,"ROTATED_PUBLICATION_ANCHOR_DIVERGENCE"))

    def test_wrong_end_pin(self):
        self.assertEqual(self.verify(expected_end_receipt_sha256="f"*64),(False,"ROTATED_PUBLICATION_ANCHOR_DIVERGENCE"))

    def test_wrong_trusted_receipt(self):
        self.assertEqual(self.verify(trusted_receipt_sha256="f"*64),
            (False,"ROTATED_PUBLICATION_TRUSTED_PREFIX_DIVERGENCE"))

    def test_minimum_rollback(self):
        for bad in (1,4,True,2.0):
            self.assertEqual(self.verify(minimum_sequence=bad),(False,"ROTATED_PUBLICATION_ROLLBACK"))

    def test_exact_current_minimum(self):
        self.assertTrue(self.verify(minimum_sequence=3,trusted_receipt_sha256=_digest(self.receipts[-1]))[0])

    def test_restored_backup(self):
        self.assertEqual(self.verify(db=self.f.f.backup),(False,"ROTATED_CHECKPOINT_CHAIN_ROLLBACK"))

    def test_missing_source(self):
        self.assertEqual(self.verify(checkpoint_config=None),(False,"ROTATED_PUBLICATION_SOURCE_REQUIRED"))

    def test_invalid_source_end(self):
        self.assertEqual(self.verify(checkpoint_config=dict(self.source,expected_end_sha256="f"*64)),
            (False,"ROTATED_CHECKPOINT_CHAIN_ANCHOR_DIVERGENCE"))

    def test_caller_transaction_preserved(self):
        self.db.execute("BEGIN")
        try:
            self.assertEqual(pub.inspect(db=self.db,**self.config()),(False,"INVALID_ROTATED_PUBLICATION_RUNTIME"))
            self.assertTrue(self.db.in_transaction)
            self.assertTrue(pub.verify_in_transaction(db=self.db,**self.config())[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_execution_denied(self):
        self.assertFalse(pub.execution_permitted())
