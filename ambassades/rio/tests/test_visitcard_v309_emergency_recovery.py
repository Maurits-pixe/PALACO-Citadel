"""Emergency succession preserves only previously anchored historical proofs."""
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_visitcard_v308_recovery_succession as prior
import visitcard_v309_emergency_recovery as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical


class EmergencyRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.RecoverySuccessionTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.authority={n:Ed25519PrivateKey.generate() for n in ("emergency1","emergency2")}

    def emergency(self,reason="KEY_LOSS",preserved=None,**changes):
        self.f.advance()
        old,new=prior.public(self.f.initial),prior.public(self.f.incoming)
        p=candidate.emergency_subject(authority_keys=prior.public(self.authority),
            reason=reason,preserved_entries=self.f.f.entries if preserved is None else preserved,
            federation_id=self.f.ledger["federation_id"],generation=1,effective_count=5,
            lifecycle_prefix=_hash(self.f.ledger["events"][3]),previous_pin=candidate.ZERO,
            outgoing_keys=old,incoming_keys=new,
            retired=tuple(sorted(_hash(k) for k in old.values())))
        p.update(changes)
        self.f.rotations=(_canonical(dict(authority=sign(p,self.authority,candidate.EMERGENCY),
            incoming=sign(p,self.f.incoming,candidate.EMERGENCY_IN))),)
        self.f.current=self.f.incoming

    def params(self,previous=None,**changes):
        previous=self.f.f.entries if previous is None else previous
        a=self.f.params(previous=previous)
        keys=prior.public(self.authority)
        p=candidate.subject(federation_id=self.f.ledger["federation_id"],entries=a["entries"],
            previous_entries=previous,ledger_head=self.f.ledger["expected_head"],
            ledger_checkpoint_pin=self.f.ledger["expected_checkpoint_sha256"],
            recovery_roster_pin=a["recovery_roster_pin"],witness_keys=a["witness_keys"],
            succession_sha256=a["expected_succession_sha256"],
            current_recovery_roster_pin=a["expected_current_recovery_roster_sha256"],
            authority_roster_pin=roster(keys))
        p.update(changes)
        raw=_canonical(sign(p,self.f.f.private,candidate.DOMAIN))
        return dict(a,authority_keys=keys,authority_roster_pin=roster(keys),
            checkpoint_raw=raw,expected_checkpoint_sha256=_hash(raw))

    def test_normal_legacy_history(self):
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))
        self.assertFalse(candidate.execution_permitted())

    def test_normal_succession_still_valid(self):
        self.f.advance()
        self.f.rotate()
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))

    def test_loss_without_outgoing_signature(self):
        self.emergency()
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))

    def test_compromise_preserves_anchored_proof(self):
        self.emergency(reason="KEY_COMPROMISE")
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))

    def test_unanchored_pre_emergency_proof_refused(self):
        self.emergency()
        self.assertFalse(candidate.inspect(**self.params(previous=()))[0])

    def test_authority_cannot_omit_preserved_proof(self):
        self.emergency(preserved=())
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_false_emergency_reason(self):
        self.emergency(reason="KEY_LOSS",revocation="TEMPORARY")
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_authority_cannot_be_outgoing_pair(self):
        self.authority=self.f.initial
        self.emergency()
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_authority_cannot_be_incoming_pair(self):
        self.authority=self.f.incoming
        self.emergency()
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_wrong_authority_pin(self):
        self.emergency()
        self.assertFalse(candidate.inspect(**dict(self.params(),authority_roster_pin="f"*64))[0])

    def test_wrong_lifecycle_prefix(self):
        self.emergency(lifecycle_prefix_sha256="f"*64)
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_wrong_previous_set_anchor(self):
        self.emergency()
        self.assertFalse(candidate.inspect(**dict(self.params(),expected_previous_set_sha256="f"*64))[0])

    def test_transaction_boundary(self):
        self.emergency()
        a=self.params()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.inspect(**a)[0])
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(candidate.verify_in_transaction(**a),(True,candidate.PASS))
        self.db.rollback()
