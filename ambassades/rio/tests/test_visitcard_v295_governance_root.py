"""v29.5 governance-root continuity with synthetic real Ed25519 signatures."""
import json
import unittest
import test_visitcard_v294_recovery_authority as prior
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash, ZERO
from visitcard_v291_publication_history import history_pin
from visitcard_witness_enrollment import _canonical
import visitcard_v295_governance_root as candidate


class GovernanceRootTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.RecoveryAuthorityTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.initial = self.f.constitution
        self.current = self.initial
        self.governance = self.f.f.f.new("gov")
        self.roots = []

    def public(self, private):
        return self.f.public(private)

    def advance(self, incoming=None, reason="KEY_COMPROMISE", **changes):
        p = self.f.f.f
        incoming = p.new("root"+str(len(self.roots))) if incoming is None else incoming
        payload = candidate.root_subject(**p.f.f.f.scope,
            genesis_pin=p.first["previous_pin"], generation=len(self.roots)+1,
            effective_publication=len(p.pins)+1, previous_receipt_pin=p.pins[-1],
            previous_rotation_pin=_hash(self.roots[-1]) if self.roots else ZERO,
            old_keys=self.public(self.current), new_keys=self.public(incoming),
            governance_keys=self.public(self.governance), reason=reason,
            authority_prefix_pin=candidate.authority_pin(tuple(self.f.authorities)),
            publisher_prefix_pin=candidate.succession_pin(tuple(p.rotations)))
        payload.update(changes)
        self.roots.append(_canonical(dict(
            governance=sign(payload,self.governance,candidate.ROOT_DOMAIN),
            incoming=sign(payload,incoming,candidate.ROOT_IN))))
        self.current = incoming
        self.f.constitution = incoming
        self.f.advance()

    def check(self, **changes):
        p = self.f.f.f
        args = p.params()
        authorities = tuple(self.f.authorities)
        roots = tuple(self.roots)
        count = len(p.pins)
        args.update(recovery_keys=self.public(self.f.initial),
            expected_recovery_roster_sha256=roster(self.public(self.f.initial)),
            constitution_keys=self.public(self.initial),
            constitution_roster_pin=roster(self.public(self.initial)),
            authority_rotations=authorities, expected_authority_sha256=candidate.authority_pin(authorities),
            minimum_authority_count=len(authorities),
            trusted_authority_prefix_sha256=candidate.authority_pin(authorities),
            expected_current_recovery_roster_sha256=roster(self.public(self.f.current)),
            minimum_publication_count=max(1,count-1),
            trusted_prefix_sha256=history_pin(p.pins[:max(1,count-1)]),
            governance_keys=self.public(self.governance),
            governance_roster_pin=roster(self.public(self.governance)),
            root_rotations=roots, expected_root_sha256=candidate.root_pin(roots),
            minimum_root_count=len(roots), trusted_root_prefix_sha256=candidate.root_pin(roots),
            expected_current_constitution_roster_sha256=roster(self.public(self.current)))
        args.update(changes)
        return candidate.inspect(db=p.db, **args)

    def test_existing_history(self):
        self.f.advance()
        self.assertEqual(self.check(), (True, candidate.PASS))
        self.assertFalse(candidate.execution_permitted())

    def test_root_recovery_without_outgoing_signatures(self):
        self.advance()
        self.assertEqual(self.check(), (True, candidate.PASS))

    def test_two_roots_preserve_historical_authority_signatures(self):
        self.advance()
        self.advance(reason="KEY_LOSS")
        self.assertEqual(self.check(), (True, candidate.PASS))

    def test_retired_root_reuse(self):
        self.advance()
        self.advance(incoming=self.initial)
        self.assertEqual(self.check(), (False, "CONSTITUTION_ROOT_RETIRED_OR_RESERVED"))

    def test_governance_reuse(self):
        self.governance = self.initial
        self.assertEqual(self.check(), (False, "GOVERNANCE_WITNESS_REUSE"))

    def test_new_root_cannot_reuse_governance(self):
        self.advance(incoming=self.governance)
        self.assertEqual(self.check(), (False, "CONSTITUTION_ROOT_RETIRED_OR_RESERVED"))

    def test_wrong_governance_pin(self):
        self.advance()
        self.assertEqual(self.check(governance_roster_pin="f"*64),
                         (False, "GOVERNANCE_ROSTER_DIVERGENCE"))

    def test_signed_false_authority_prefix(self):
        self.advance(authority_prefix_sha256="f"*64)
        self.assertFalse(self.check()[0])

    def test_signed_false_publisher_prefix(self):
        self.advance(publisher_prefix_sha256="f"*64)
        self.assertFalse(self.check()[0])

    def test_missing_anchored_root_predecessor(self):
        self.advance()
        self.advance()
        self.assertEqual(self.check(minimum_root_count=0,
            trusted_root_prefix_sha256=candidate.root_pin(())),
            (False, "CONSTITUTION_ROOT_PREDECESSOR_NOT_ANCHORED"))

    def test_wrong_root_pin_or_current_roster(self):
        self.advance()
        self.assertEqual(self.check(expected_root_sha256="f"*64),
                         (False, "CONSTITUTION_ROOT_ANCHOR_DIVERGENCE"))
        self.assertEqual(self.check(expected_current_constitution_roster_sha256=
                                    roster(self.public(self.initial))),
                         (False, "CONSTITUTION_ROOT_END_DIVERGENCE"))

    def test_tampered_governance_signature(self):
        self.advance()
        event = json.loads(self.roots[-1])
        signatures = event["governance"]["signatures"]
        name = next(iter(signatures))
        sig = signatures[name]
        signatures[name] = ("A" if sig[0] != "A" else "B")+sig[1:]
        self.roots[-1] = _canonical(event)
        self.assertFalse(self.check()[0])

    def test_caller_transaction_untouched(self):
        db = self.f.f.f.db
        db.execute("BEGIN")
        self.assertFalse(self.check()[0])
        self.assertTrue(db.in_transaction)
        db.rollback()
