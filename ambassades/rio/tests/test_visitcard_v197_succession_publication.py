"""Real Ed25519 publication receipts over a rotated quarantine history."""
import copy
import sqlite3
import unittest
from contextlib import closing
import test_visitcard_v193_rotated_checkpoint as fixture
import visitcard_v196_succession_publication as publication
from visitcard_v173_state_transition import roster
from visitcard_v74_trusted_time import _digest

class SuccessionPublicationTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedCheckpointTests("test_authentic_rotated_checkpoint")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.private=self.f.s.generate("publication")
        self.keys=self.f.s.public(self.private)
        self.cp={k:v for k,v in self.f.args().items() if k not in ("identity","marker_pin")}
        self.pins=[_digest(self.f.envelope([],0)),_digest(self.f.old),_digest(self.f.current)]
        self.receipts=self.build(self.pins)
        self.previous=self.receipts[:2]

    def build(self,pins):
        receipts=[]
        previous=publication.GENESIS
        for g,pin in enumerate(pins):
            p=publication.subject(identity=self.f.identity,marker_pin=self.f.marker,
                generation=g,succession_prefix=self.f.lineage[:g],
                checkpoint_pin=pin,previous_receipt_pin=previous,
                publication_keys=self.keys)
            env=self.f.s.envelope(p,publication.DOMAIN,self.private)
            receipts.append(env)
            previous=_digest(env)
        return receipts

    def args(self):
        return dict(identity=self.f.identity,marker_pin=self.f.marker,
            checkpoint_config=self.cp,receipts=self.receipts,
            expected_receipts_sha256=_digest(self.receipts),previous_receipts=self.previous,
            expected_previous_receipts_sha256=_digest(self.previous),
            publication_keys=self.keys,expected_publication_roster_sha256=roster(self.keys))

    def verify(self,**changes):
        result=publication.inspect(db=self.db,**dict(self.args(),**changes))
        self.assertFalse(self.db.in_transaction)
        return result

    def test_authentic_three_generation_chain(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_SUCCESSION_PUBLICATION_INFORMATIONAL_HOLD"))

    def test_same_history(self):
        self.assertTrue(self.verify(previous_receipts=self.receipts,
            expected_previous_receipts_sha256=_digest(self.receipts))[0])

    def test_missing_generation(self):
        self.assertFalse(self.verify(receipts=self.receipts[:2])[0])

    def test_previous_below_floor(self):
        self.assertFalse(self.verify(previous_receipts=self.receipts[:1],
            expected_previous_receipts_sha256=_digest(self.receipts[:1]))[0])

    def test_signed_conflicting_prefix(self):
        fork=self.build(["f"*64]+self.pins[1:])
        self.assertEqual(self.verify(receipts=fork,expected_receipts_sha256=_digest(fork)),
            (False,"SUCCESSION_PUBLICATION_PREFIX_DIVERGENCE"))

    def test_signed_conflicting_history_against_independent_pin(self):
        fork=self.build(["f"*64]+self.pins[1:])
        self.assertEqual(self.verify(receipts=fork,previous_receipts=fork[:2]),
            (False,"SUCCESSION_PUBLICATION_HISTORY_PIN_DIVERGENCE"))

    def test_signed_current_checkpoint_divergence(self):
        fork=self.build(self.pins[:2]+["f"*64])
        self.assertEqual(self.verify(receipts=fork,expected_receipts_sha256=_digest(fork)),
            (False,"SUCCESSION_PUBLICATION_CHECKPOINT_DIVERGENCE"))

    def test_signed_historical_checkpoint_divergence(self):
        fork=self.build([self.pins[0],"f"*64,self.pins[2]])
        self.assertEqual(self.verify(receipts=fork,previous_receipts=fork[:2],
            expected_receipts_sha256=_digest(fork),expected_previous_receipts_sha256=_digest(fork[:2])),
            (False,"SUCCESSION_PUBLICATION_CHECKPOINT_DIVERGENCE"))

    def test_forged_signature_with_recomputed_pin(self):
        chain=copy.deepcopy(self.receipts)
        sig=chain[-1]["signatures"]
        sig["publication-a"]=sig["publication-b"]
        self.assertFalse(self.verify(receipts=chain,expected_receipts_sha256=_digest(chain))[0])

    def test_signed_wrong_receipt_predecessor(self):
        chain=copy.deepcopy(self.receipts)
        p=dict(chain[-1]["payload"],previous_receipt_sha256="f"*64)
        chain[-1]=self.f.s.envelope(p,publication.DOMAIN,self.private)
        self.assertFalse(self.verify(receipts=chain,expected_receipts_sha256=_digest(chain))[0])

    def test_wrong_roster_pin(self):
        self.assertEqual(self.verify(expected_publication_roster_sha256="0"*64),
            (False,"SUCCESSION_PUBLICATION_ROSTER_DIVERGENCE"))

    def test_retired_public_key_reused(self):
        self.private["publication-a"]=self.f.s.initial["initial-a"]
        self.keys=self.f.s.public(self.private)
        self.receipts=self.build(self.pins)
        self.previous=self.receipts[:2]
        self.assertEqual(self.verify(),(False,"QUARANTINE_HISTORICAL_WITNESS_REUSE"))

    def test_reserved_publication_name(self):
        self.assertEqual(self.verify(reserved_names=["publication-a"]),
            (False,"SUCCESSION_PUBLICATION_WITNESS_REUSE"))

    def test_reserved_publication_key(self):
        self.assertEqual(self.verify(reserved_public_keys=[self.keys["publication-a"]]),
            (False,"SUCCESSION_PUBLICATION_WITNESS_REUSE"))

    def test_wrong_previous_history_pin(self):
        self.assertEqual(self.verify(expected_previous_receipts_sha256="0"*64),
            (False,"SUCCESSION_PUBLICATION_HISTORY_PIN_DIVERGENCE"))

    def test_persistent_reopen(self):
        with closing(sqlite3.connect(self.f.f.f.c.f.path)) as reopened:
            self.assertEqual(publication.inspect(db=reopened,**self.args()),
                (True,"VERIFIED_SUCCESSION_PUBLICATION_INFORMATIONAL_HOLD"))

    def test_caller_transaction_ownership(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.assertTrue(publication.verify_in_transaction(db=self.db,**self.args())[0])
            self.assertFalse(publication.inspect(db=self.db,**self.args())[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_execution_denied(self):
        self.assertFalse(publication.execution_permitted())
