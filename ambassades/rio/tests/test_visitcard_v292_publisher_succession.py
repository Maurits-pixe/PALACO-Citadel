"""v29.2 real synthetic historical publisher rotations."""
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import test_visitcard_v290_publication_recovery as prior
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v288_producer_journal import _history, _hash, ZERO
from visitcard_v291_publication_history import history_pin
from visitcard_v173_state_transition import roster
from visitcard_witness_enrollment import _canonical
import visitcard_v290_publication_recovery as publication
import visitcard_v292_publisher_succession as candidate


class PublisherSuccessionTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.PublicationRecoveryTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.initial = self.f.private
        self.first = self.f.params()
        self.assertTrue(publication.reconcile(**self.first)[0])
        self.db = self.first["db"]
        self.checkpoints = (self.first["previous_raw"], self.first["current_raw"])
        self.pins = [self.first["expected_receipt_sha256"]]
        self.rotations = []
        self.current = self.initial

    def public(self, private):
        return self.f.f.public(private)

    def advance(self, incoming, rotate=True):
        journal = self.f.f.f
        self.db.execute("BEGIN")
        try:
            state = _history(self.db, **journal.scope)
        finally:
            self.db.rollback()
        policy = state["policy"]
        if policy["state"] == "REVOKED":
            key = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            raw = journal.make_policy(policy["revision"]+1, "ACTIVE", key)
            self.active = key
        else:
            raw = journal.make_policy(policy["revision"]+1, "REVOKED", self.active)
        self.assertTrue(journal.update(raw, head=state["head"])[0])
        self.f.old = self.f.new
        self.f.new = self.f.f.params()
        args = self.f.params(incoming)
        self.assertTrue(publication.reconcile(**args)[0])
        if rotate:
            payload = candidate.subject(**journal.scope,
                genesis_pin=self.first["previous_pin"], generation=len(self.rotations)+1,
                effective_publication=len(self.pins)+1, previous_receipt_pin=self.pins[-1],
                previous_rotation_pin=_hash(self.rotations[-1]) if self.rotations else ZERO,
                old_keys=self.public(self.current), new_keys=self.public(incoming))
            self.rotations.append(_canonical(dict(outgoing=sign(payload,self.current,candidate.OUT),
                incoming=sign(payload,incoming,candidate.IN))))
        self.current = incoming
        self.pins.append(args["expected_receipt_sha256"])
        self.checkpoints += (args["current_raw"],)

    def params(self):
        return dict(self.f.f.f.scope, checkpoints=self.checkpoints,
            expected_genesis_sha256=self.first["previous_pin"],
            expected_history_sha256=history_pin(self.pins),
            expected_end_receipt_sha256=self.pins[-1],
            expected_publication_count=len(self.pins), minimum_publication_count=1,
            trusted_prefix_sha256=history_pin(self.pins[:1]), minimum_journal_count=2,
            checkpoint_keys=self.first["checkpoint_keys"],
            checkpoint_roster_pin=self.first["checkpoint_roster_pin"],
            initial_publisher_keys=self.public(self.initial),
            initial_publisher_roster_pin=roster(self.public(self.initial)),
            rotations=tuple(self.rotations),
            expected_succession_sha256=candidate.succession_pin(tuple(self.rotations)),
            minimum_rotation_count=len(self.rotations),
            trusted_succession_prefix_sha256=candidate.succession_pin(tuple(self.rotations)),
            expected_current_roster_sha256=roster(self.public(self.current)))

    def check(self, **changes):
        return candidate.inspect(db=self.db, **dict(self.params(), **changes))

    def new(self, prefix="q"):
        return {prefix+str(i): Ed25519PrivateKey.generate() for i in (1,2)}

    def test_fixed_history_compatible(self):
        self.assertEqual(self.check(), (True, candidate.PASS))
        self.assertFalse(self.db.in_transaction)
        self.assertFalse(candidate.execution_permitted())

    def test_rotation_and_historical_signatures(self):
        self.advance(self.new())
        self.assertEqual(self.check(), (True, candidate.PASS))

    def test_two_rotations(self):
        self.advance(self.new("q"))
        self.advance(self.new("r"))
        self.assertEqual(self.check(), (True, candidate.PASS))

    def test_retired_roster_cannot_return(self):
        self.advance(self.new())
        self.advance(self.initial)
        self.assertEqual(self.check(),
                         (False, "PUBLICATION_SUCCESSION_RETIRED_OR_RESERVED_WITNESS"))

    def test_rotated_receipt_without_transition_refused(self):
        self.advance(self.new(), rotate=False)
        self.assertFalse(self.check()[0])

    def test_wrong_external_succession_pins(self):
        self.advance(self.new())
        self.assertFalse(self.check(expected_succession_sha256="f"*64)[0])
        self.assertFalse(self.check(trusted_succession_prefix_sha256="f"*64)[0])
        self.assertFalse(self.check(minimum_rotation_count=2)[0])

    def test_wrong_current_roster(self):
        self.advance(self.new())
        self.assertFalse(self.check(expected_current_roster_sha256=
                                    roster(self.public(self.initial)))[0])

    def test_wrong_receipt_binding_even_with_both_signatures(self):
        self.advance(self.new())
        import json
        event = json.loads(self.rotations[0])
        payload = event["incoming"]["payload"]
        payload["previous_receipt_sha256"] = "f"*64
        self.rotations[0] = _canonical(dict(outgoing=sign(payload,self.initial,candidate.OUT),
            incoming=sign(payload,self.current,candidate.IN)))
        self.assertFalse(self.check()[0])

    def test_wrong_incoming_signature(self):
        self.advance(self.new())
        import json
        event = json.loads(self.rotations[0])
        name = next(iter(event["incoming"]["signatures"]))
        sig = event["incoming"]["signatures"][name]
        event["incoming"]["signatures"][name] = ("A" if sig[0] != "A" else "B")+sig[1:]
        self.rotations[0] = _canonical(event)
        self.assertFalse(self.check()[0])

    def test_rotation_order_and_bounds(self):
        self.advance(self.new("q"))
        self.advance(self.new("r"))
        self.rotations.reverse()
        self.assertFalse(self.check()[0])

    def test_caller_transaction_untouched(self):
        self.db.execute("BEGIN")
        self.assertFalse(self.check()[0])
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
