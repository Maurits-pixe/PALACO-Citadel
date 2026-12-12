"""v29.4 constitutionally signed authority succession with real test keys."""
import json
import unittest
import test_visitcard_v293_emergency_publisher_recovery as prior
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash, ZERO
from visitcard_v291_publication_history import history_pin
from visitcard_witness_enrollment import _canonical
import visitcard_v294_recovery_authority as candidate


class RecoveryAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.EmergencyPublisherTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.initial = self.f.recovery
        self.current = self.initial
        self.constitution = self.f.f.new("c")
        self.authorities = []

    def public(self, private):
        return self.f.f.public(private)

    def advance(self, incoming=None, reason="KEY_COMPROMISE", **changes):
        p = self.f.f
        incoming = p.new("h"+str(len(self.authorities))) if incoming is None else incoming
        payload = candidate.authority_subject(**p.f.f.f.scope,
            genesis_pin=p.first["previous_pin"], generation=len(self.authorities)+1,
            effective_publication=len(p.pins)+1, previous_receipt_pin=p.pins[-1],
            previous_rotation_pin=_hash(self.authorities[-1]) if self.authorities else ZERO,
            old_keys=self.public(self.current), new_keys=self.public(incoming),
            constitution_keys=self.public(self.constitution), reason=reason)
        payload.update(changes)
        self.authorities.append(_canonical(dict(
            constitution=sign(payload,self.constitution,candidate.AUTH_DOMAIN),
            incoming=sign(payload,incoming,candidate.AUTH_IN))))
        self.current = incoming
        self.f.recovery = incoming
        self.f.emergency(incoming=p.new("e"+str(len(self.authorities))))

    def check(self, **changes):
        args = self.f.f.params()
        history = tuple(self.authorities)
        count = len(self.f.f.pins)
        args.update(recovery_keys=self.public(self.initial),
            expected_recovery_roster_sha256=roster(self.public(self.initial)),
            constitution_keys=self.public(self.constitution),
            constitution_roster_pin=roster(self.public(self.constitution)),
            authority_rotations=history, expected_authority_sha256=candidate.authority_pin(history),
            minimum_authority_count=len(history),
            trusted_authority_prefix_sha256=candidate.authority_pin(history),
            expected_current_recovery_roster_sha256=roster(self.public(self.current)),
            minimum_publication_count=max(1,count-1),
            trusted_prefix_sha256=history_pin(self.f.f.pins[:max(1,count-1)]))
        args.update(changes)
        return candidate.inspect(db=self.f.f.db, **args)

    def test_unchanged_history(self):
        self.assertEqual(self.check(), (True, candidate.PASS))
        self.assertFalse(candidate.execution_permitted())

    def test_recovery_authority_rotation_and_emergency(self):
        self.advance()
        self.assertEqual(self.check(), (True, candidate.PASS))

    def test_two_generations_preserve_historical_emergency_signatures(self):
        self.advance()
        self.advance(reason="KEY_LOSS")
        self.assertEqual(self.check(), (True, candidate.PASS))

    def test_retired_recovery_cannot_return(self):
        self.advance()
        self.advance(incoming=self.initial)
        self.assertEqual(self.check(), (False, "RECOVERY_AUTHORITY_RETIRED_OR_RESERVED"))

    def test_wrong_constitution_pin(self):
        self.advance()
        self.assertEqual(self.check(constitution_roster_pin="f"*64),
                         (False, "CONSTITUTION_ROSTER_DIVERGENCE"))

    def test_constitution_cannot_reuse_recovery(self):
        self.constitution = self.initial
        self.assertEqual(self.check(), (False, "CONSTITUTION_WITNESS_REUSE"))

    def test_new_recovery_cannot_reuse_constitution(self):
        self.advance(incoming=self.constitution)
        self.assertEqual(self.check(), (False, "RECOVERY_AUTHORITY_RETIRED_OR_RESERVED"))

    def test_wrong_predecessor_signed_by_both_pairs(self):
        self.advance(previous_receipt_sha256="f"*64)
        self.assertFalse(self.check()[0])

    def test_wrong_authority_history_pin(self):
        self.advance()
        self.assertEqual(self.check(expected_authority_sha256="f"*64),
                         (False, "RECOVERY_AUTHORITY_ANCHOR_DIVERGENCE"))

    def test_missing_anchored_predecessor(self):
        self.advance()
        self.advance()
        self.assertEqual(self.check(minimum_authority_count=0,
            trusted_authority_prefix_sha256=candidate.authority_pin(())),
            (False, "RECOVERY_AUTHORITY_PREDECESSOR_NOT_ANCHORED"))

    def test_old_recovery_signature_after_rotation_refused(self):
        self.advance()
        event = json.loads(self.f.f.rotations[-1])
        payload = event["incoming"]["payload"]
        payload["recovery_roster_sha256"] = roster(self.public(self.initial))
        self.f.f.rotations[-1] = _canonical(dict(
            recovery=sign(payload,self.initial,candidate.RECOVERY_OUT),
            incoming=sign(payload,self.f.f.current,candidate.RECOVERY_IN)))
        self.assertFalse(self.check()[0])

    def test_tampered_constitution_signature(self):
        self.advance()
        event = json.loads(self.authorities[-1])
        signatures = event["constitution"]["signatures"]
        name = next(iter(signatures))
        sig = signatures[name]
        signatures[name] = ("A" if sig[0] != "A" else "B")+sig[1:]
        self.authorities[-1] = _canonical(event)
        self.assertFalse(self.check()[0])

    def test_wrong_current_roster(self):
        self.advance()
        self.assertEqual(self.check(expected_current_recovery_roster_sha256=
                                    roster(self.public(self.initial))),
                         (False, "RECOVERY_AUTHORITY_END_DIVERGENCE"))

    def test_caller_transaction_untouched(self):
        self.f.f.db.execute("BEGIN")
        self.assertFalse(self.check()[0])
        self.assertTrue(self.f.f.db.in_transaction)
        self.f.f.db.rollback()
