"""Dual independent custody integration regressions with disposable keys."""
import base64
import copy
import unittest
import visitcard_v278_rotated_publication_custody as custody
import test_visitcard_v277_rotated_checkpoint_publication as fixture
from visitcard_v74_trusted_time import _digest

class RotatedCustodyTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.RotatedPublicationTests("test_authentic_three_publication_receipts")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.s=self.f.f.s
        self.identity=self.f.f.identity
        self.a=self.s.generate("custody-a")
        self.b=self.s.generate("custody-b")
        self.keys_a=self.s.public(self.a)
        self.keys_b=self.s.public(self.b)
        self.source=self.f.config()
        for field in ("identity","transition_keys","expected_transition_roster_sha256",
                      "reserved_names","reserved_public_keys"):
            del self.source[field]
        self.env_a=self.sign("A")
        self.env_b=self.sign("B")

    def sign(self,role,**changes):
        private=self.a if role=="A" else self.b
        domain=custody.DOMAIN_A if role=="A" else custody.DOMAIN_B
        p=custody.subject(identity=self.identity,receipts=self.f.receipts,
            checkpoints=self.f.f.checkpoints,observer=role,observer_keys=self.s.public(private))
        p.update(changes)
        return self.s.envelope(p,domain,private)

    def config(self,**changes):
        args=dict(identity=self.identity,transition_keys=self.f.f.transition_keys,
            expected_transition_roster_sha256=custody.roster(self.f.f.transition_keys),
            publication_config=self.source,observer_a=self.env_a,observer_b=self.env_b,
            keys_a=self.keys_a,keys_b=self.keys_b,
            expected_roster_a_sha256=custody.roster(self.keys_a),
            expected_roster_b_sha256=custody.roster(self.keys_b),
            reserved_names=(),reserved_public_keys=())
        args.update(changes)
        args.setdefault("expected_a_sha256",_digest(args["observer_a"]))
        args.setdefault("expected_b_sha256",_digest(args["observer_b"]))
        return args

    def verify(self,db=None,**changes):
        target=self.db if db is None else db
        result=custody.inspect(db=target,**self.config(**changes))
        self.assertFalse(target.in_transaction)
        return result

    def test_authentic_dual_custody(self):
        before=self.f.f.f.f.state()
        self.assertEqual(self.verify(),(True,"VERIFIED_DUAL_ROTATED_PUBLICATION_CUSTODY_INFORMATIONAL_HOLD"))
        self.assertEqual(self.f.f.f.f.state(),before)

    def test_missing_a_signature(self):
        env=copy.deepcopy(self.env_a)
        del env["signatures"]["custody-a-a"]
        self.assertFalse(self.verify(observer_a=env)[0])

    def test_missing_b_signature(self):
        env=copy.deepcopy(self.env_b)
        del env["signatures"]["custody-b-a"]
        self.assertFalse(self.verify(observer_b=env)[0])

    def test_forged_a_signature(self):
        env=copy.deepcopy(self.env_a)
        env["signatures"]["custody-a-a"]=base64.urlsafe_b64encode(bytes(64)).decode().rstrip("=")
        self.assertFalse(self.verify(observer_a=env)[0])

    def test_forged_b_signature(self):
        env=copy.deepcopy(self.env_b)
        env["signatures"]["custody-b-a"]=base64.urlsafe_b64encode(bytes(64)).decode().rstrip("=")
        self.assertFalse(self.verify(observer_b=env)[0])

    def test_swapped_attestations(self):
        self.assertFalse(self.verify(observer_a=self.env_b,observer_b=self.env_a)[0])

    def test_cross_domain(self):
        env=self.s.envelope(self.env_a["payload"],custody.DOMAIN_B,self.a)
        self.assertFalse(self.verify(observer_a=env)[0])

    def test_signed_conflicting_publication_history(self):
        self.assertFalse(self.verify(observer_a=self.sign("A",publication_history_sha256="f"*64))[0])

    def test_signed_conflicting_checkpoint_history(self):
        self.assertFalse(self.verify(observer_b=self.sign("B",checkpoint_history_sha256="f"*64))[0])

    def test_both_signed_conflicting_succession(self):
        self.assertFalse(self.verify(observer_a=self.sign("A",succession_history_sha256="f"*64),
            observer_b=self.sign("B",succession_history_sha256="f"*64))[0])

    def test_signed_conflicting_anchor(self):
        self.assertFalse(self.verify(observer_b=self.sign("B",anchor_sha256="f"*64))[0])

    def test_wrong_attestation_pins(self):
        for field in ("expected_a_sha256","expected_b_sha256"):
            self.assertFalse(self.verify(**{field:"f"*64})[0])

    def test_wrong_roster_pins(self):
        for field in ("expected_roster_a_sha256","expected_roster_b_sha256"):
            self.assertEqual(self.verify(**{field:"f"*64}),(False,"ROTATED_CUSTODY_ROSTER_DIVERGENCE"))

    def test_shared_observer_key(self):
        keys=dict(self.keys_b,**{"custody-b-a":self.keys_a["custody-a-a"]})
        self.assertEqual(self.verify(keys_b=keys,expected_roster_b_sha256=custody.roster(keys)),
            (False,"ROTATED_CUSTODY_WITNESS_REUSE"))

    def test_shared_observer_name(self):
        keys={"custody-a-a":self.keys_b["custody-b-a"],"custody-b-b":self.keys_b["custody-b-b"]}
        self.assertEqual(self.verify(keys_b=keys,expected_roster_b_sha256=custody.roster(keys)),
            (False,"ROTATED_CUSTODY_WITNESS_REUSE"))

    def test_transition_key_reuse(self):
        keys=dict(self.keys_a,**{"custody-a-a":next(iter(self.f.f.transition_keys.values()))})
        self.assertEqual(self.verify(keys_a=keys,expected_roster_a_sha256=custody.roster(keys)),
            (False,"ROTATED_CUSTODY_WITNESS_REUSE"))

    def test_historical_checkpoint_key_reuse(self):
        for historical in self.f.f.keys:
            keys=dict(self.keys_a,**{"custody-a-a":next(iter(historical.values()))})
            self.assertEqual(self.verify(keys_a=keys,expected_roster_a_sha256=custody.roster(keys)),
                (False,"ANCHOR_LEDGER_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))

    def test_publication_key_reuse(self):
        keys=dict(self.keys_b,**{"custody-b-a":self.f.keys["publication-a"]})
        self.assertEqual(self.verify(keys_b=keys,expected_roster_b_sha256=custody.roster(keys)),
            (False,"ROTATED_PUBLICATION_WITNESS_REUSE"))

    def test_reserved_names_and_keys(self):
        self.assertEqual(self.verify(reserved_names=("custody-a-a",)),(False,"ROTATED_CUSTODY_WITNESS_REUSE"))
        self.assertEqual(self.verify(reserved_public_keys=(self.keys_b["custody-b-b"],)),
            (False,"ROTATED_CUSTODY_WITNESS_REUSE"))

    def test_invalid_reserved_key(self):
        self.assertEqual(self.verify(reserved_public_keys=(b"x",)),(False,"INVALID_ROTATED_CUSTODY_RESERVED_ROSTER"))

    def test_missing_source(self):
        self.assertEqual(self.verify(publication_config=None),(False,"ROTATED_CUSTODY_SOURCE_REQUIRED"))

    def test_invalid_source_end(self):
        self.assertEqual(self.verify(publication_config=dict(self.source,expected_end_receipt_sha256="f"*64)),
            (False,"ROTATED_PUBLICATION_ANCHOR_DIVERGENCE"))

    def test_restored_backup(self):
        self.assertEqual(self.verify(db=self.f.f.f.backup),(False,"ROTATED_CHECKPOINT_CHAIN_ROLLBACK"))

    def test_caller_transaction_preserved(self):
        self.db.execute("BEGIN")
        try:
            self.assertEqual(custody.inspect(db=self.db,**self.config()),(False,"INVALID_ROTATED_CUSTODY_RUNTIME"))
            self.assertTrue(self.db.in_transaction)
            self.assertTrue(custody.verify_in_transaction(db=self.db,**self.config())[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_execution_denied(self):
        self.assertFalse(custody.execution_permitted())
