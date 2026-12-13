"""Independent incident set anchors and original signature re-verification."""
import json
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_visitcard_v300_federation_integrity as prior
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical
import visitcard_v300_federation_integrity as storage
import visitcard_v301_incident_anchors as candidate


class IncidentAnchorTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.FederationIntegrityTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db = self.f.db
        self.private = {n:Ed25519PrivateKey.generate() for n in ("anchor1","anchor2")}
        self.pins = []

    def add(self, old=None):
        config = self.f.old if old is None else old
        ok, status, pin = storage.record(db=self.db, **config)
        self.assertTrue(ok,status)
        self.pins.append(pin)
        self.pins.sort()
        return pin

    def params(self, previous=(), **changes):
        old = self.f.old
        keys = self.f.f.public(self.private)
        fields = dict(federation_id=old["federation_id"],
            federation_roster_pin=old["federation_roster_pin"],
            registry_roster_pin=old["registry_roster_pin"],
            observer_a_pin=old["expected_observer_a_roster_sha256"],
            observer_b_pin=old["expected_observer_b_roster_sha256"],
            anchor_keys=keys)
        payload = candidate.subject(**fields,pins=tuple(self.pins),previous_pins=previous)
        payload.update(changes)
        raw = _canonical(sign(payload,self.private,candidate.DOMAIN))
        return dict(fields, db=self.db, federation_keys=old["federation_keys"],
            registry_keys=old["registry_keys"], observer_a_keys=old["observer_a_keys"],
            observer_b_keys=old["observer_b_keys"], anchor_roster_pin=roster(keys),
            checkpoint_raw=raw, expected_checkpoint_sha256=_hash(raw),
            expected_set_sha256=candidate.set_pin(tuple(self.pins)), expected_count=len(self.pins),
            previous_pins=previous, expected_previous_set_sha256=candidate.set_pin(previous))

    def test_empty_ledger(self):
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))
        self.assertFalse(candidate.execution_permitted())
        self.assertIsNone(self.db.execute("SELECT name FROM sqlite_master WHERE name=?",
                                         (storage.TABLE,)).fetchone())

    def test_exact_incident_set(self):
        self.add()
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))

    def test_extension_preserves_previous_set(self):
        self.add()
        previous=tuple(self.pins)
        self.f.advance()
        self.add(self.f.extract(self.f.f.params(b_changes=dict(head="e"*64))))
        self.assertEqual(candidate.inspect(**self.params(previous)),(True,candidate.PASS))

    def test_deleted_incident(self):
        self.add()
        args=self.params(tuple(self.pins))
        self.db.execute("DROP TRIGGER main.rio_v300_no_delete")
        self.db.execute("DELETE FROM main."+storage.TABLE)
        self.db.commit()
        self.assertEqual(candidate.inspect(**args),(False,"INCIDENT_SET_ROLLBACK"))

    def test_unanchored_new_incident(self):
        args=self.params()
        self.add()
        self.assertEqual(candidate.inspect(**args),(False,"INCIDENT_SET_ANCHOR_DIVERGENCE"))

    def test_tampered_checkpoint_subject(self):
        self.add()
        self.assertFalse(candidate.inspect(**self.params(count=2))[0])

    def test_wrong_external_pins(self):
        self.add()
        for field in ("expected_checkpoint_sha256","expected_set_sha256",
                      "expected_previous_set_sha256","anchor_roster_pin"):
            self.assertFalse(candidate.inspect(**dict(self.params(),**{field:"e"*64}))[0])

    def test_observer_cannot_anchor(self):
        self.private=self.f.f.a
        self.assertEqual(candidate.inspect(**self.params()),(False,"INCIDENT_CHECKPOINT_WITNESS_REUSE"))

    def test_modified_incident_even_with_new_digest_and_checkpoint(self):
        pin=self.add()
        raw=self.db.execute("SELECT evidence FROM main."+storage.TABLE+" WHERE pin=?",(pin,)).fetchone()[0]
        data=json.loads(raw)
        data["conflict_heights"]=[999]
        altered=_canonical(data)
        altered_pin=_hash(storage.INCIDENT_DOMAIN+altered)
        self.db.execute("DROP TRIGGER main.rio_v300_no_update")
        self.db.execute("UPDATE main."+storage.TABLE+" SET pin=?,evidence=? WHERE pin=?",
                        (altered_pin,altered,pin))
        self.db.commit()
        self.pins=[altered_pin]
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_invalid_prior_set(self):
        pin=self.add()
        args=self.params()
        self.assertFalse(candidate.inspect(**dict(args,previous_pins=(pin,pin)))[0])

    def test_wrong_scope(self):
        self.add()
        args=self.params()
        self.assertFalse(candidate.inspect(**dict(args,federation_id="e"*64))[0])

    def test_transaction_boundary(self):
        args=self.params()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.inspect(**args)[0])
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(candidate.verify_in_transaction(**args),(True,candidate.PASS))
        self.db.rollback()
