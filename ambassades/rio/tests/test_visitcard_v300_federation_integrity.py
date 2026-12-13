"""Durable conflict evidence and read-only reconciliation with real signatures."""
import sqlite3
import unittest
from unittest.mock import patch
import test_visitcard_v299_registry_checkpoints as prior
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical
import visitcard_v300_federation_integrity as candidate


class FederationIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.IndependentRegistryTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.f.f.append(self.f.f.other())
        self.db = self.f.f.local["db"]
        self.old = self.extract(self.f.params(b_changes=dict(head="f"*64)))

    def extract(self, args):
        fields = ("federation_id","federation_keys","registry_keys","registry_roster_pin",
            "observer_a_keys","observer_b_keys","expected_observer_a_roster_sha256",
            "expected_observer_b_roster_sha256","observation_a_raw","observation_b_raw",
            "expected_observation_a_sha256","expected_observation_b_sha256")
        return dict({k:args[k] for k in fields},
                    federation_roster_pin=args["expected_federation_roster_sha256"])

    def record(self):
        ok, status, pin = candidate.record(db=self.db, **self.old)
        self.assertEqual((ok,status), (True,candidate.RECORDED))
        return pin

    def resolution(self, pin, selected=None, **changes):
        args = self.f.params()
        selected = self.old["expected_observation_a_sha256"] if selected is None else selected
        p = candidate.resolution_subject(federation_id=args["federation_id"], incident_pin=pin,
            selected_observation_pin=selected, count=args["expected_count"],
            head=args["expected_head"], prefix_count=args["minimum_count"],
            prefix_head=args["trusted_prefix_head"], registry_keys=args["registry_keys"])
        p.update(changes)
        raw = _canonical(sign(p,self.f.f.registry,candidate.RESOLUTION_DOMAIN))
        return dict(args, expected_incident_sha256=pin, incident_config=self.old,
                    selected_observation_pin=selected, resolution_raw=raw,
                    expected_resolution_sha256=_hash(raw))

    def advance(self):
        self.f.f.append(self.f.f.other(citadel=2,producer_id="d"*64,registry_identity="e"*64))

    def test_record_audit_and_idempotence(self):
        pin = self.record()
        self.assertEqual(candidate.record(db=self.db, **self.old),(True,candidate.ALREADY,pin))
        self.assertEqual(candidate.audit(db=self.db,expected_incident_sha256=pin,**self.old),
                         (True,candidate.AUDITED))
        self.assertFalse(candidate.execution_permitted())

    def test_swap_observers_same_incident(self):
        pin = self.record()
        swapped = dict(self.old)
        for a,b in (("observer_a_keys","observer_b_keys"),
                    ("expected_observer_a_roster_sha256","expected_observer_b_roster_sha256"),
                    ("observation_a_raw","observation_b_raw"),
                    ("expected_observation_a_sha256","expected_observation_b_sha256")):
            swapped[a],swapped[b] = swapped[b],swapped[a]
        self.assertEqual(candidate.record(db=self.db,**swapped),(True,candidate.ALREADY,pin))

    def test_equal_or_unsynchronized_views_not_conflict(self):
        for args in (self.f.params(), self.f.params(b_changes=dict(
                count=1,head=_hash(self.f.f.events[0])))):
            self.assertFalse(candidate.record(db=self.db,**self.extract(args))[0])

    def test_bad_signature_or_pin_refused(self):
        self.assertFalse(candidate.record(db=self.db,**dict(self.old,
            expected_observation_b_sha256="e"*64))[0])

    def test_missing_and_modified_storage(self):
        pin = self.record()
        self.db.execute("DROP TRIGGER main.rio_v300_no_update")
        self.db.execute("UPDATE main."+candidate.TABLE+" SET evidence=? WHERE pin=?",(b"{}",pin))
        self.db.commit()
        self.assertFalse(candidate.audit(db=self.db,expected_incident_sha256=pin,**self.old)[0])
        self.assertFalse(candidate.record(db=self.db,**self.old)[0])

    def test_append_only_triggers(self):
        pin = self.record()
        for sql in ("DELETE FROM main."+candidate.TABLE+" WHERE pin=?",
                    "UPDATE main."+candidate.TABLE+" SET evidence=x'00' WHERE pin=?"):
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(sql,(pin,))
            self.db.rollback()

    def test_capacity_fail_closed(self):
        with patch.object(candidate,"MAX_INCIDENTS",0):
            self.assertEqual(candidate.record(db=self.db,**self.old)[1],"INCIDENT_CAPACITY")

    def test_reconciliation_preserves_incident(self):
        pin = self.record()
        self.advance()
        self.assertEqual(candidate.reconcile(**self.resolution(pin)),(True,candidate.PASS))
        self.assertEqual(candidate.audit(db=self.db,expected_incident_sha256=pin,**self.old),
                         (True,candidate.AUDITED))

    def test_same_height_cannot_reconcile(self):
        pin = self.record()
        self.assertEqual(candidate.reconcile(**self.resolution(pin)),
                         (False,"RECONCILIATION_NO_ADVANCEMENT"))

    def test_selected_false_history_refused(self):
        pin = self.record()
        self.advance()
        self.assertEqual(candidate.reconcile(**self.resolution(pin,
            selected=self.old["expected_observation_b_sha256"])),
            (False,"RECONCILIATION_SELECTED_HISTORY_DIVERGENCE"))

    def test_signed_false_resolution_subject(self):
        pin = self.record()
        self.advance()
        self.assertFalse(candidate.reconcile(**self.resolution(pin, head_sha256="f"*64))[0])

    def test_current_revocation_refused(self):
        pin = self.record()
        self.f.f.append(self.f.f.member,"REVOKE")
        self.assertEqual(candidate.reconcile(**self.resolution(pin)),
                         (False,"RECONCILIATION_CURRENT_EVIDENCE_REFUSED"))

    def test_caller_transaction_untouched(self):
        self.db.execute("BEGIN")
        self.assertFalse(candidate.record(db=self.db,**self.old)[0])
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
