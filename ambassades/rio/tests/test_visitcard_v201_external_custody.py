"""Real Ed25519 custody observations over independently pinned test evidence."""
import copy
import sqlite3
import unittest
from contextlib import closing
import test_visitcard_v197_succession_publication as fixture
import visitcard_v200_external_custody as custody
from visitcard_v173_state_transition import roster
from visitcard_v74_trusted_time import _digest

class ExternalCustodyTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SuccessionPublicationTests("test_authentic_three_generation_chain")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.s=self.f.f.s
        self.identity=self.f.f.identity
        self.marker=self.f.f.marker
        self.publication={k:v for k,v in self.f.args().items() if k not in ("identity","marker_pin")}
        self.a=self.s.generate("observer-a")
        self.b=self.s.generate("observer-b")
        self.sign()

    def envelope(self,observer,private,**changes):
        cp=self.publication["checkpoint_config"]
        lineage=cp["succession_config"]
        args=dict(identity=self.identity,marker_pin=self.marker,generation=len(lineage["history"]),
            succession_pin=lineage["expected_history_sha256"],
            publication_pin=self.publication["expected_receipts_sha256"],
            checkpoint_pin=cp["expected_checkpoint_sha256"],observer=observer,
            observer_keys=self.s.public(private))
        args.update(changes)
        p=custody.subject(**args)
        return self.s.envelope(p,custody.DOMAIN_A if observer=="A" else custody.DOMAIN_B,private)

    def sign(self):
        self.ea=self.envelope("A",self.a)
        self.eb=self.envelope("B",self.b)

    def args(self):
        ka=self.s.public(self.a)
        kb=self.s.public(self.b)
        return dict(identity=self.identity,marker_pin=self.marker,publication_config=self.publication,
            observer_a=self.ea,observer_b=self.eb,expected_a_sha256=_digest(self.ea),
            expected_b_sha256=_digest(self.eb),keys_a=ka,keys_b=kb,
            expected_roster_a_sha256=roster(ka),expected_roster_b_sha256=roster(kb))

    def verify(self,**changes):
        result=custody.inspect(db=self.db,**dict(self.args(),**changes))
        self.assertFalse(self.db.in_transaction)
        return result

    def test_authentic_four_signatures(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_DUAL_EXTERNAL_CUSTODY_INFORMATIONAL_HOLD"))

    def test_signed_conflicting_publication_view(self):
        env=self.envelope("B",self.b,publication_pin="f"*64)
        self.assertFalse(self.verify(observer_b=env,expected_b_sha256=_digest(env))[0])

    def test_signed_conflicting_succession_view(self):
        env=self.envelope("A",self.a,succession_pin="f"*64)
        self.assertFalse(self.verify(observer_a=env,expected_a_sha256=_digest(env))[0])

    def test_signed_conflicting_checkpoint_view(self):
        env=self.envelope("B",self.b,checkpoint_pin="f"*64)
        self.assertFalse(self.verify(observer_b=env,expected_b_sha256=_digest(env))[0])

    def test_signed_stale_generation(self):
        env=self.envelope("A",self.a,generation=1)
        self.assertFalse(self.verify(observer_a=env,expected_a_sha256=_digest(env))[0])

    def test_wrong_observer_pin(self):
        self.assertFalse(self.verify(expected_b_sha256="0"*64)[0])

    def test_wrong_roster_pin(self):
        self.assertEqual(self.verify(expected_roster_a_sha256="0"*64),
            (False,"EXTERNAL_CUSTODY_ROSTER_DIVERGENCE"))

    def test_forged_signature_with_recomputed_pin(self):
        env=copy.deepcopy(self.eb)
        sig=env["signatures"]
        sig["observer-b-a"]=sig["observer-b-b"]
        self.assertFalse(self.verify(observer_b=env,expected_b_sha256=_digest(env))[0])

    def test_cross_domain_signature(self):
        env=self.s.envelope(self.eb["payload"],custody.DOMAIN_A,self.b)
        self.assertFalse(self.verify(observer_b=env,expected_b_sha256=_digest(env))[0])

    def test_shared_observer_key_under_different_name(self):
        self.b["observer-b-a"]=self.a["observer-a-a"]
        self.sign()
        self.assertEqual(self.verify(),(False,"EXTERNAL_CUSTODY_WITNESS_REUSE"))

    def test_shared_observer_name_with_fresh_key(self):
        self.b["observer-a-a"]=self.b.pop("observer-b-a")
        self.sign()
        self.assertEqual(self.verify(),(False,"EXTERNAL_CUSTODY_WITNESS_REUSE"))

    def test_retired_succession_key_reuse(self):
        self.a["observer-a-a"]=self.s.initial["initial-a"]
        self.sign()
        self.assertEqual(self.verify(),(False,"QUARANTINE_HISTORICAL_WITNESS_REUSE"))

    def test_publication_key_reuse(self):
        self.b["observer-b-a"]=self.f.private["publication-a"]
        self.sign()
        self.assertEqual(self.verify(),(False,"SUCCESSION_PUBLICATION_WITNESS_REUSE"))

    def test_reserved_name_conflict(self):
        self.assertEqual(self.verify(reserved_names=["observer-a-a"]),
            (False,"EXTERNAL_CUSTODY_WITNESS_REUSE"))

    def test_reserved_key_conflict(self):
        self.assertEqual(self.verify(reserved_public_keys=[self.s.public(self.b)["observer-b-a"]]),
            (False,"EXTERNAL_CUSTODY_WITNESS_REUSE"))

    def test_missing_publication(self):
        self.assertEqual(self.verify(publication_config=None),
            (False,"EXTERNAL_CUSTODY_PUBLICATION_REQUIRED"))

    def test_persistent_reopen(self):
        with closing(sqlite3.connect(self.f.f.f.f.c.f.path)) as reopened:
            self.assertEqual(custody.inspect(db=reopened,**self.args()),
                (True,"VERIFIED_DUAL_EXTERNAL_CUSTODY_INFORMATIONAL_HOLD"))

    def test_caller_transaction_ownership(self):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.assertTrue(custody.verify_in_transaction(db=self.db,**self.args())[0])
            self.assertFalse(custody.inspect(db=self.db,**self.args())[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_execution_denied(self):
        self.assertFalse(custody.execution_permitted())
