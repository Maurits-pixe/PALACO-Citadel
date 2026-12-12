"""v29.3 emergency recovery with real synthetic Ed25519 witnesses."""
import json
import unittest
import test_visitcard_v292_publisher_succession as prior
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v291_publication_history import history_pin
from visitcard_witness_enrollment import _canonical
import visitcard_v293_emergency_publisher_recovery as candidate


class EmergencyPublisherTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.PublisherSuccessionTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.recovery = self.f.new("g")

    def emergency(self, incoming=None, reason="KEY_COMPROMISE", **changes):
        incoming = self.f.new("e") if incoming is None else incoming
        self.f.advance(incoming)
        old = json.loads(self.f.rotations[-1])["incoming"]["payload"]
        old.update(scope="RIO-V29.3-EMERGENCY-PUBLISHER-RECOVERY",
                   recovery_roster_sha256=roster(self.f.public(self.recovery)),
                   reason=reason, revocation="PERMANENT")
        old.update(changes)
        self.f.rotations[-1] = _canonical(dict(
            recovery=sign(old, self.recovery, candidate.RECOVERY_OUT),
            incoming=sign(old, incoming, candidate.RECOVERY_IN)))

    def check(self, **changes):
        args = self.f.params()
        args.update(recovery_keys=self.f.public(self.recovery),
                    expected_recovery_roster_sha256=roster(self.f.public(self.recovery)))
        args.update(changes)
        return candidate.inspect(db=self.f.db, **args)

    def test_existing_cooperative_history(self):
        self.f.advance(self.f.new("q"))
        self.assertEqual(self.check(), (True, candidate.PASS))
        self.assertFalse(candidate.execution_permitted())

    def test_emergency_without_outgoing_signatures(self):
        self.emergency()
        self.assertEqual(self.check(), (True, candidate.PASS))

    def test_lost_key_recovery(self):
        self.emergency(reason="KEY_LOSS")
        self.assertEqual(self.check(), (True, candidate.PASS))

    def test_recovery_after_cooperative_rotation_needs_external_prefix(self):
        self.f.advance(self.f.new("q"))
        self.emergency()
        self.assertEqual(self.check(), (False, "EMERGENCY_RECOVERY_PREDECESSOR_NOT_ANCHORED"))
        self.assertEqual(self.check(minimum_publication_count=2,
                         trusted_prefix_sha256=history_pin(self.f.pins[:2])),
                         (True, candidate.PASS))

    def test_missing_trusted_rotation_prefix(self):
        self.f.advance(self.f.new("q"))
        self.emergency()
        self.assertEqual(self.check(minimum_publication_count=2,
                         trusted_prefix_sha256=history_pin(self.f.pins[:2]),
                         minimum_rotation_count=0,
                         trusted_succession_prefix_sha256=candidate.succession_pin(())),
                         (False, "EMERGENCY_RECOVERY_PREDECESSOR_NOT_ANCHORED"))

    def test_wrong_recovery_pin(self):
        self.emergency()
        self.assertEqual(self.check(expected_recovery_roster_sha256="f"*64),
                         (False, "EMERGENCY_RECOVERY_ROSTER_DIVERGENCE"))

    def test_recovery_cannot_reuse_publisher(self):
        self.recovery = self.f.initial
        self.assertEqual(self.check(), (False, "EMERGENCY_RECOVERY_WITNESS_REUSE"))

    def test_recovery_cannot_reuse_checkpoint(self):
        self.recovery = self.f.f.f.private
        self.assertEqual(self.check(), (False, "EMERGENCY_RECOVERY_WITNESS_REUSE"))

    def test_incoming_cannot_reuse_recovery(self):
        self.emergency(incoming=self.recovery)
        self.assertEqual(self.check(), (False, "PUBLICATION_SUCCESSION_RETIRED_OR_RESERVED_WITNESS"))

    def test_retired_publisher_cannot_return(self):
        self.emergency()
        self.f.advance(self.f.initial)
        self.assertEqual(self.check(), (False, "PUBLICATION_SUCCESSION_RETIRED_OR_RESERVED_WITNESS"))

    def test_wrong_predecessor_and_reason(self):
        self.emergency(previous_receipt_sha256="f"*64)
        self.assertFalse(self.check()[0])

    def test_invalid_reason(self):
        self.emergency(reason="CONVENIENCE")
        self.assertFalse(self.check()[0])

    def test_signature_tampering(self):
        self.emergency()
        event = json.loads(self.f.rotations[-1])
        signatures = event["recovery"]["signatures"]
        name = next(iter(signatures))
        sig = signatures[name]
        signatures[name] = ("B" if sig[0] == "A" else "A") + sig[1:]
        self.f.rotations[-1] = _canonical(event)
        self.assertFalse(self.check()[0])

    def test_transaction_boundary(self):
        self.emergency()
        self.f.db.execute("BEGIN")
        self.assertFalse(self.check()[0])
        self.assertTrue(self.f.db.in_transaction)
        self.f.db.rollback()
