"""Authority succession, anchored historical emergency replay, and role isolation."""
import json
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_visitcard_v309_emergency_recovery as prior
import test_visitcard_v308_recovery_succession as helpers
import visitcard_v304_encrypted_custody as storage
import visitcard_v310_authority_succession as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical


def pair(prefix):
    return {prefix+str(i):Ed25519PrivateKey.generate() for i in (1,2)}


class AuthoritySuccessionTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.EmergencyRecoveryTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.gov=pair("governance310")
        self.incoming=pair("authority-next")
        self.history=()
        self.current=self.f.authority
        self.minimum_recovery=0

    def advance_after_emergency(self):
        self.f.emergency()
        r=self.f.f
        journal=r.f.f.f
        active=storage.key_pin(b"x"*32)
        # Read current active key from the signed lifecycle, then retire it.
        old=json.loads(r.ledger["events"][-1])["payload"]["key_sha256"]
        journal.append("RETIRE",old)
        journal.append("ACTIVATE",active)
        r.ledger=journal.params(active=active)
        r.ledger.pop("db",None)
        r.anchor(6,active)
        self.minimum_recovery=1

    def rotate(self,effective=7,reason="PLANNED",**changes):
        r=self.f.f
        old,new=helpers.public(self.f.authority),helpers.public(self.incoming)
        prefix_count=sum(json.loads(raw)["incoming"]["payload"]["effective_count"]<effective
                         for raw in r.rotations)
        p=candidate.authority_subject(governance_keys=helpers.public(self.gov),reason=reason,
            recovery_prefix_pin=candidate.succession_pin(r.rotations[:prefix_count]),
            recovery_prefix_count=prefix_count,federation_id=r.ledger["federation_id"],
            generation=1,effective_count=effective,
            lifecycle_prefix=_hash(r.ledger["events"][effective-2]),previous_pin=candidate.ZERO,
            outgoing_keys=old,incoming_keys=new,retired=tuple(sorted(_hash(k) for k in old.values())))
        p.update(changes)
        self.history=(_canonical(dict(governance=sign(p,self.gov,candidate.AUTH_GOV),
                                      incoming=sign(p,self.incoming,candidate.AUTH_IN))),)
        self.current=self.incoming

    def params(self,**changes):
        a=self.f.params()
        gk=helpers.public(self.gov)
        p=candidate.subject(federation_id=a["ledger"]["federation_id"],entries=a["entries"],
            previous_entries=a["previous_entries"],ledger_head=a["ledger"]["expected_head"],
            ledger_checkpoint_pin=a["ledger"]["expected_checkpoint_sha256"],
            recovery_roster_pin=a["recovery_roster_pin"],witness_keys=a["witness_keys"],
            succession_sha256=a["expected_succession_sha256"],
            current_recovery_roster_pin=a["expected_current_recovery_roster_sha256"],
            authority_roster_pin=a["authority_roster_pin"],governance_roster_pin=roster(gk),
            authority_sha256=candidate.authority_pin(self.history),
            current_authority_roster_pin=roster(helpers.public(self.current)))
        p.update(changes)
        raw=_canonical(sign(p,self.f.f.f.private,candidate.DOMAIN))
        return dict(a,governance_keys=gk,governance_roster_pin=roster(gk),
            authority_history=self.history,expected_authority_sha256=candidate.authority_pin(self.history),
            minimum_authority_count=0,trusted_authority_prefix_sha256=candidate.authority_pin(()),
            expected_current_authority_roster_sha256=roster(helpers.public(self.current)),
            minimum_succession_count=self.minimum_recovery,
            trusted_succession_prefix_sha256=candidate.succession_pin(self.f.f.rotations[:self.minimum_recovery]),
            checkpoint_raw=raw,expected_checkpoint_sha256=_hash(raw))

    def test_existing_emergency_generation(self):
        self.f.emergency()
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))
        self.assertFalse(candidate.execution_permitted())

    def test_historical_emergency_survives_authority_rotation(self):
        self.advance_after_emergency()
        self.rotate()
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))

    def test_authority_loss_without_outgoing_signature(self):
        self.advance_after_emergency()
        self.rotate(reason="KEY_LOSS")
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))

    def test_authority_compromise_without_outgoing_signature(self):
        self.advance_after_emergency()
        self.rotate(reason="KEY_COMPROMISE")
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))

    def test_unanchored_recovery_predecessor_refused(self):
        self.advance_after_emergency()
        self.rotate()
        self.minimum_recovery=0
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_old_authority_refused_after_boundary(self):
        self.advance_after_emergency()
        self.rotate(effective=5)
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_authority_reuse_refused(self):
        self.advance_after_emergency()
        self.incoming=self.f.authority
        self.rotate()
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_recovery_pair_cannot_be_authority(self):
        self.advance_after_emergency()
        self.incoming=self.f.f.incoming
        self.rotate()
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_governance_cannot_be_initial_authority(self):
        self.gov=self.f.authority
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_false_signed_recovery_prefix(self):
        self.advance_after_emergency()
        self.rotate(recovery_prefix_sha256="f"*64)
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_wrong_external_authority_anchors(self):
        self.advance_after_emergency()
        self.rotate()
        a=self.params()
        for field in ("expected_authority_sha256","trusted_authority_prefix_sha256",
                      "expected_current_authority_roster_sha256","governance_roster_pin"):
            self.assertFalse(candidate.inspect(**dict(a,**{field:"f"*64}))[0])

    def test_anchored_authority_history(self):
        self.advance_after_emergency()
        self.rotate()
        a=self.params()
        a.update(minimum_authority_count=1,
                 trusted_authority_prefix_sha256=candidate.authority_pin(self.history))
        self.assertEqual(candidate.inspect(**a),(True,candidate.PASS))

    def test_transaction_boundary(self):
        a=self.params()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.inspect(**a)[0])
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(candidate.verify_in_transaction(**a),(True,candidate.PASS))
        self.db.rollback()
