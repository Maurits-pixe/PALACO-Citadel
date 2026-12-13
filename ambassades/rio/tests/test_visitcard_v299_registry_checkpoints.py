"""Signed independent federation checkpoint observations and real registry replay."""
import json
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import test_visitcard_v298_membership_registry as prior
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical
import visitcard_v299_registry_checkpoints as candidate


class IndependentRegistryTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.MembershipRegistryTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.a = {n: Ed25519PrivateKey.generate() for n in ("observer-a1","observer-a2")}
        self.b = {n: Ed25519PrivateKey.generate() for n in ("observer-b1","observer-b2")}

    def public(self, private):
        return {n:k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
                for n,k in private.items()}

    def params(self, a_changes=None, b_changes=None):
        config = self.f.params()
        for label, private, changes in (("a",self.a,a_changes),("b",self.b,b_changes)):
            keys = self.public(private)
            fields = dict(federation_id=config["federation_id"], count=config["expected_count"],
                head=config["expected_head"], prefix_count=config["minimum_count"],
                prefix_head=config["trusted_prefix_head"],
                federation_roster_pin=config["expected_federation_roster_sha256"],
                registry_roster_pin=config["registry_roster_pin"], observer_keys=keys)
            fields.update(changes or {})
            raw = _canonical(sign(candidate.subject(**fields),private,candidate.DOMAIN))
            config.update({f"observer_{label}_keys":keys,
                f"expected_observer_{label}_roster_sha256":roster(keys),
                f"observation_{label}_raw":raw,f"expected_observation_{label}_sha256":_hash(raw)})
        return config

    def check(self, **changes):
        return candidate.inspect(**dict(self.params(), **changes))

    def test_exact_views_and_real_evidence(self):
        self.assertEqual(self.check(), (True, candidate.PASS))
        self.assertFalse(candidate.execution_permitted())
        self.assertFalse(self.f.local["db"].in_transaction)

    def test_valid_extension(self):
        self.f.append(self.f.other())
        self.assertEqual(self.check(), (True, candidate.PASS))

    def test_authenticated_same_height_split_view(self):
        self.f.append(self.f.other())
        args = self.params(b_changes=dict(head="f"*64))
        self.assertEqual(candidate.inspect(**args), (False, "REGISTRY_AUTHENTICATED_SPLIT_VIEW"))

    def test_authenticated_historical_prefix_conflict(self):
        self.f.append(self.f.other())
        args = self.params(b_changes=dict(prefix_head="f"*64))
        self.assertEqual(candidate.inspect(**args), (False, "REGISTRY_AUTHENTICATED_SPLIT_VIEW"))

    def test_different_height_is_not_equivocation(self):
        self.f.append(self.f.other())
        args = self.params(b_changes=dict(count=1,head=_hash(self.f.events[0])))
        self.assertEqual(candidate.inspect(**args), (False, "REGISTRY_OBSERVATION_NOT_SYNCHRONIZED"))

    def test_matching_observers_cannot_override_local_anchor(self):
        self.f.append(self.f.other())
        args = self.params(a_changes=dict(head="f"*64),b_changes=dict(head="f"*64))
        self.assertEqual(candidate.inspect(**args),
                         (False, "REGISTRY_OBSERVATION_LOCAL_ANCHOR_DIVERGENCE"))

    def test_invalid_signature_not_classified_as_split_view(self):
        self.f.append(self.f.other())
        args = self.params(b_changes=dict(head="f"*64))
        envelope = json.loads(args["observation_b_raw"])
        sigs = envelope["signatures"]
        name = next(iter(sigs))
        sigs[name] = ("A" if sigs[name][0] != "A" else "B")+sigs[name][1:]
        raw = _canonical(envelope)
        args.update(observation_b_raw=raw,expected_observation_b_sha256=_hash(raw))
        self.assertEqual(candidate.inspect(**args), (False, "INVALID_REGISTRY_OBSERVATION"))

    def test_reused_observer_pair_refused(self):
        self.b = self.a
        self.assertEqual(self.check(), (False, "REGISTRY_OBSERVER_ROLE_REUSE"))

    def test_registry_witness_cannot_observe(self):
        self.a = self.f.registry
        self.assertEqual(self.check(), (False, "REGISTRY_OBSERVER_ROLE_REUSE"))

    def test_historical_root_cannot_observe(self):
        # The local fixture's initial constitutional roster is reserved.
        self.a = self.f.f.f.f.initial
        self.assertEqual(self.check(), (False, "REGISTRY_OBSERVER_ROLE_REUSE"))

    def test_wrong_external_pins(self):
        for field in ("expected_observer_a_roster_sha256","expected_observer_b_roster_sha256",
                      "expected_observation_a_sha256","expected_observation_b_sha256"):
            self.assertFalse(self.check(**{field:"f"*64})[0])

    def test_local_revocation_cannot_be_overridden(self):
        self.f.append(self.f.member,"REVOKE")
        self.assertEqual(self.check(), (False, "REGISTRY_OBSERVATION_EVIDENCE_REFUSED"))

    def test_transaction_boundary(self):
        db = self.f.local["db"]
        args = self.params()
        db.execute("BEGIN")
        self.assertFalse(candidate.inspect(**args)[0])
        self.assertTrue(db.in_transaction)
        self.assertEqual(candidate.verify_in_transaction(**args), (True,candidate.PASS))
        db.rollback()
