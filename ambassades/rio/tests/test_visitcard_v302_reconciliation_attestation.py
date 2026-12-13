"""v30.2 real incident, complete checkpoint and reconciliation fixtures."""
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_visitcard_v301_incident_anchors as prior
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical
import visitcard_v302_reconciliation_attestation as candidate


class ReconciliationAttestationTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.IncidentAnchorTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db = self.f.db
        self.pin = self.f.add()
        self.f.f.advance()
        self.private = {n:Ed25519PrivateKey.generate() for n in ("attestor1","attestor2")}

    def params(self, anchors=None, current=None, **changes):
        a = dict(self.f.params() if anchors is None else anchors)
        c = dict(self.f.f.resolution(self.pin) if current is None else current)
        a.pop("db",None)
        c.pop("db",None)
        keys = self.f.f.f.public(self.private)
        payload = candidate.subject(federation_id=c["federation_id"],incident_pin=self.pin,
            incident_checkpoint_pin=a["expected_checkpoint_sha256"],
            incident_set_pin=a["expected_set_sha256"],resolution_pin=c["expected_resolution_sha256"],
            observation_a_pin=c["expected_observation_a_sha256"],
            observation_b_pin=c["expected_observation_b_sha256"],
            evidence_pin=c["expected_evidence_sha256"],membership_pin=c["expected_membership_sha256"],
            attestor_keys=keys)
        payload.update(changes)
        raw = _canonical(sign(payload,self.private,candidate.DOMAIN))
        return dict(db=self.db,anchors=a,current=c,attestor_keys=keys,
            attestor_roster_pin=roster(keys),attestation_raw=raw,
            expected_attestation_sha256=_hash(raw))

    def test_record_and_audit(self):
        args=self.params()
        self.assertEqual(candidate.record(**args),(True,candidate.RECORDED))
        self.assertEqual(candidate.inspect(**args),(True,candidate.PASS))
        self.assertEqual(candidate.record(**args),(True,candidate.ALREADY))
        self.assertFalse(candidate.execution_permitted())

    def test_read_only_missing_receipt(self):
        self.assertFalse(candidate.inspect(**self.params())[0])
        self.assertIsNone(self.db.execute("SELECT name FROM sqlite_master WHERE name=?",
                                         (candidate.TABLE,)).fetchone())

    def test_wrong_checkpoint_refused(self):
        a=self.f.params()
        a["expected_set_sha256"]="f"*64
        self.assertFalse(candidate.record(**self.params(anchors=a))[0])

    def test_false_signed_attestation_refused(self):
        self.assertFalse(candidate.record(**self.params(incident_set_sha256="f"*64))[0])

    def test_bad_resolution_refused(self):
        c=self.f.f.resolution(self.pin,head_sha256="f"*64)
        self.assertFalse(candidate.record(**self.params(current=c))[0])

    def test_wrong_selected_history(self):
        c=self.f.f.resolution(self.pin,selected=self.f.f.old["expected_observation_b_sha256"])
        self.assertFalse(candidate.record(**self.params(current=c))[0])

    def test_attestor_cannot_reuse_anchor(self):
        self.private=self.f.private
        self.assertFalse(candidate.record(**self.params())[0])

    def test_attestor_cannot_reuse_observer(self):
        self.private=self.f.f.f.a
        self.assertFalse(candidate.record(**self.params())[0])

    def test_conflicting_valid_receipt_refused(self):
        first=self.params()
        self.assertEqual(candidate.record(**first),(True,candidate.RECORDED))
        # A second valid checkpoint with a different previous set is not
        # permitted to replace the first attestation of this incident.
        second=self.params(anchors=self.f.params(tuple(self.f.pins)))
        self.assertEqual(candidate.record(**second),
                         (False,"RECONCILIATION_ATTESTATION_CONFLICT"))
        self.assertEqual(candidate.inspect(**first),(True,candidate.PASS))

    def test_capacity_fail_closed(self):
        with patch.object(candidate,"MAX_RECEIPTS",0):
            self.assertEqual(candidate.record(**self.params()),
                             (False,"RECONCILIATION_ATTESTATION_CAPACITY"))

    def test_missing_incident_after_receipt(self):
        args=self.params()
        self.assertTrue(candidate.record(**args)[0])
        self.db.execute("DROP TRIGGER main.rio_v300_no_delete")
        self.db.execute("DELETE FROM main.rio_v300_split_view_incidents")
        self.db.commit()
        self.assertFalse(candidate.inspect(**args)[0])

    def test_receipt_tampering(self):
        args=self.params()
        self.assertTrue(candidate.record(**args)[0])
        self.db.execute("DROP TRIGGER main.rio_v302_no_update")
        self.db.execute("UPDATE main."+candidate.TABLE+" SET attestation=x'00'")
        self.db.commit()
        self.assertFalse(candidate.inspect(**args)[0])

    def test_caller_transaction_untouched(self):
        args=self.params()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.record(**args)[0])
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
