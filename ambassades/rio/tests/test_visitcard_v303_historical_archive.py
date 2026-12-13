"""Historical archive real replay, signatures and local receipt continuity."""
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_visitcard_v302_reconciliation_attestation as prior
import visitcard_v302_reconciliation_attestation as receipt
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical
import visitcard_v303_historical_archive as candidate


class HistoricalArchiveTests(unittest.TestCase):
    def setUp(self):
        self.f = prior.ReconciliationAttestationTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db = self.f.db
        self.config = self.f.params()
        self.assertEqual(receipt.record(**self.config),(True,receipt.RECORDED))
        self.raw,self.pin = candidate.prepare(**self.config)
        self.private = {n:Ed25519PrivateKey.generate() for n in ("archive1","archive2")}
        self.federation = self.config["current"]["federation_id"]

    def params(self, **changes):
        keys = self.f.f.f.f.public(self.private)
        p = candidate.subject(federation_id=self.federation,incident_pin=self.f.pin,
            snapshot_pin=self.pin,attestation_pin=self.config["expected_attestation_sha256"],
            archive_keys=keys)
        p.update(changes)
        seal = _canonical(sign(p,self.private,candidate.DOMAIN))
        return dict(db=self.db,federation_id=self.federation,snapshot_raw=self.raw,
            expected_snapshot_sha256=self.pin,seal_raw=seal,expected_seal_sha256=_hash(seal),
            archive_keys=keys,archive_roster_pin=roster(keys))

    def store(self):
        args=self.params()
        self.assertEqual(candidate.record(**args),(True,candidate.RECORDED))
        return args

    def audit_args(self,args,previous=(),**changes):
        entries=((self.f.pin,self.pin,args["expected_seal_sha256"]),)
        p=candidate.ledger_subject(federation_id=self.federation,entries=entries,
            previous_entries=previous,archive_keys=args["archive_keys"])
        p.update(changes)
        raw=_canonical(sign(p,self.private,candidate.LEDGER_DOMAIN))
        return dict(db=self.db,federation_id=self.federation,entries=entries,
            expected_set_sha256=candidate.set_pin(entries),previous_entries=previous,
            expected_previous_set_sha256=candidate.set_pin(previous),
            archive_keys=args["archive_keys"],archive_roster_pin=args["archive_roster_pin"],
            checkpoint_raw=raw,expected_checkpoint_sha256=_hash(raw))

    def test_record_audit_retry(self):
        args=self.store()
        self.assertEqual(candidate.audit(**self.audit_args(args)),(True,candidate.PASS))
        self.assertEqual(candidate.record(**args),(True,candidate.ALREADY))
        self.assertFalse(candidate.execution_permitted())

    def test_historical_replay_after_incident_extension(self):
        args=self.store()
        # Add a new valid conflict to the live incident set.
        self.f.f.f.advance()
        self.f.f.add(self.f.f.f.extract(self.f.f.f.f.params(b_changes=dict(head="e"*64))))
        self.assertFalse(receipt.inspect(**self.config)[0])
        self.assertEqual(candidate.audit(**self.audit_args(args)),(True,candidate.PASS))
        self.assertEqual(candidate.record(**args),(True,candidate.ALREADY))

    def test_capture_changes_before_initial_record(self):
        self.f.f.f.advance()
        self.f.f.add(self.f.f.f.extract(self.f.f.f.f.params(b_changes=dict(head="e"*64))))
        self.assertEqual(candidate.record(**self.params()),
                         (False,"HISTORICAL_ARCHIVE_CAPTURE_DIVERGENCE"))

    def test_wrong_signed_snapshot_subject(self):
        self.assertFalse(candidate.record(**self.params(snapshot_sha256="f"*64))[0])

    def test_wrong_snapshot_bytes_or_pin(self):
        args=self.params()
        self.assertFalse(candidate.record(**dict(args,snapshot_raw=self.raw+b"x"))[0])
        self.assertFalse(candidate.record(**dict(args,expected_snapshot_sha256="f"*64))[0])

    def test_archivist_cannot_reuse_attestor(self):
        self.private=self.f.private
        self.assertFalse(candidate.record(**self.params())[0])

    def test_capacity_fail_closed(self):
        with patch.object(candidate,"MAX_ARCHIVES",0):
            self.assertEqual(candidate.record(**self.params()),(False,"HISTORICAL_ARCHIVE_CAPACITY"))

    def test_deleted_archive_detected(self):
        args=self.store()
        self.db.execute("DROP TRIGGER main.rio_v303_no_delete")
        self.db.execute("DELETE FROM main."+candidate.TABLE)
        self.db.commit()
        self.assertFalse(candidate.audit(**self.audit_args(args))[0])

    def test_tampered_snapshot_detected(self):
        args=self.store()
        self.db.execute("DROP TRIGGER main.rio_v303_no_update")
        self.db.execute("UPDATE main."+candidate.TABLE+" SET snapshot=x'00'")
        self.db.commit()
        self.assertFalse(candidate.audit(**self.audit_args(args))[0])

    def test_missing_original_receipt(self):
        args=self.store()
        self.db.execute("DROP TRIGGER main.rio_v302_no_delete")
        self.db.execute("DELETE FROM main."+receipt.TABLE)
        self.db.commit()
        self.assertFalse(candidate.audit(**self.audit_args(args))[0])

    def test_signed_false_ledger_and_wrong_prior_anchor(self):
        args=self.store()
        self.assertFalse(candidate.audit(**self.audit_args(args,count=2))[0])
        self.assertFalse(candidate.audit(**dict(self.audit_args(args),
                    expected_previous_set_sha256="f"*64))[0])

    def test_caller_transaction_untouched(self):
        args=self.params()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.record(**args)[0])
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
