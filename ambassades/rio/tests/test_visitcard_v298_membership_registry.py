"""v29.8 signed global registry replay and local membership integration."""
import json
import unittest
import test_visitcard_v297_federated_quarantine as prior
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash, ZERO
from visitcard_v297_federated_quarantine import membership_subject, MEMBERSHIP_DOMAIN
from visitcard_witness_enrollment import _canonical
import visitcard_v298_membership_registry as candidate


class MembershipRegistryTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.FederatedQuarantineTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.local = self.f.params()
        self.registry = self.f.f.f.f.f.f.new("reg")
        self.keys = self.f.f.f.public(self.registry)
        self.federation_id = "a"*64
        self.member = json.loads(self.local["membership_raw"])
        self.events = []
        self.append(self.member)

    def append(self, member, action="ENROLL", **changes):
        p = candidate.subject(federation_id=self.federation_id,
            sequence=len(self.events)+1, previous_pin=_hash(self.events[-1]) if self.events else ZERO,
            action=action, membership=member, federation_keys=self.local["federation_keys"],
            registry_keys=self.keys)
        p.update(changes)
        self.events.append(_canonical(sign(p,self.registry,candidate.DOMAIN)))

    def other(self, **changes):
        p = dict(self.member["payload"], mundo=1, citadel=1,
                 producer_id="b"*64, registry_identity="c"*64)
        p.update(changes)
        return sign(p,self.f.federation,MEMBERSHIP_DOMAIN)

    def params(self):
        return dict(self.local, federation_id=self.federation_id, events=tuple(self.events),
            expected_count=len(self.events), expected_head=_hash(self.events[-1]),
            minimum_count=1, trusted_prefix_head=_hash(self.events[0]),
            registry_keys=self.keys, registry_roster_pin=roster(self.keys))

    def check(self, **changes):
        return candidate.inspect(**dict(self.params(), **changes))

    def test_valid_local_membership(self):
        self.assertEqual(self.check(), (True, candidate.PASS))
        self.assertFalse(candidate.execution_permitted())
        self.assertFalse(self.local["db"].in_transaction)

    def test_distinct_citadels_and_mundos(self):
        self.append(self.other())
        self.assertEqual(self.check(), (True, candidate.PASS))

    def test_duplicate_citadel_across_mundos(self):
        self.append(self.other(citadel=self.local["citadel"]))
        self.assertFalse(self.check()[0])

    def test_duplicate_producer_and_registry(self):
        for field in ("producer_id", "registry_identity"):
            self.append(self.other(**{field:self.member["payload"][field]}))
            self.assertFalse(self.check()[0])
            self.events.pop()

    def test_revoked_local_membership_denied(self):
        self.append(self.member, "REVOKE")
        self.assertEqual(self.check(), (False, "MEMBERSHIP_NOT_ACTIVE_IN_REGISTRY"))

    def test_revoked_identity_cannot_return(self):
        self.append(self.member, "REVOKE")
        self.append(self.member)
        self.assertFalse(self.check()[0])

    def test_reassignment_with_fresh_identities(self):
        other = self.other()
        self.append(other)
        self.append(other, "REVOKE")
        self.append(self.other(producer_id="d"*64, registry_identity="e"*64))
        self.assertEqual(self.check(), (True, candidate.PASS))

    def test_wrong_revocation(self):
        self.append(self.other(), "REVOKE")
        self.assertFalse(self.check()[0])

    def test_wrong_predecessor_and_anchors(self):
        self.append(self.other(), previous_sha256="f"*64)
        self.assertFalse(self.check()[0])
        self.events.pop()
        for field in ("trusted_prefix_head","expected_head","registry_roster_pin"):
            self.assertFalse(self.check(**{field:"f"*64})[0])

    def test_rollback_against_external_count(self):
        self.append(self.other())
        self.assertFalse(self.check(events=tuple(self.events[:1]))[0])

    def test_federation_cannot_sign_registry(self):
        self.registry = self.f.federation
        self.keys = self.local["federation_keys"]
        self.events.clear()
        self.append(self.member)
        self.assertFalse(self.check()[0])

    def test_reviewer_cannot_sign_registry(self):
        self.registry = self.f.f.reviewers
        self.keys = self.local["reviewer_keys"]
        self.events.clear()
        self.append(self.member)
        self.assertEqual(self.check(), (False, "MEMBERSHIP_REGISTRY_WITNESS_ROLE_REUSE"))

    def test_noncanonical_event_and_wrong_scope(self):
        self.assertFalse(self.check(events=(self.events[0]+b" ",))[0])
        self.assertFalse(self.check(federation_id="f"*64)[0])

    def test_caller_transaction_untouched(self):
        db = self.local["db"]
        db.execute("BEGIN")
        self.assertFalse(self.check()[0])
        self.assertTrue(db.in_transaction)
        self.assertEqual(candidate.verify_in_transaction(**self.params()), (True, candidate.PASS))
        db.rollback()
