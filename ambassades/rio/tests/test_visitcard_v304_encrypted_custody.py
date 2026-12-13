"""Encrypted archive real historical replay and authenticated framing."""
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import test_visitcard_v303_historical_archive as prior
import visitcard_v303_historical_archive as plain
import visitcard_v304_encrypted_custody as candidate
from visitcard_v288_producer_journal import _hash


class EncryptedCustodyTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.HistoricalArchiveTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.key=AESGCM.generate_key(bit_length=256)

    def params(self):
        p=self.f.params()
        p.pop("db")
        p.update(key=self.key,expected_key_sha256=candidate.key_pin(self.key))
        raw,digest=candidate.seal(**p)
        return dict(db=self.db,federation_id=p["federation_id"],
            expected_incident_sha256=self.f.f.pin,
            expected_snapshot_sha256=p["expected_snapshot_sha256"],
            expected_seal_sha256=p["expected_seal_sha256"],
            archive_keys=p["archive_keys"],archive_roster_pin=p["archive_roster_pin"],
            key=self.key,expected_key_sha256=p["expected_key_sha256"],
            package_raw=raw,expected_package_sha256=digest)

    def portable(self,args):
        p=dict(args)
        p.pop("db")
        return candidate.verify_portable(**p)

    def test_portable_and_durable_ciphertext(self):
        args=self.params()
        self.assertEqual(self.portable(args),(True,candidate.PASS))
        self.assertEqual(candidate.record(**args),(True,candidate.RECORDED))
        self.assertEqual(candidate.inspect(**args),(True,candidate.PASS))
        self.assertEqual(candidate.record(**args),(True,candidate.ALREADY))
        stored=self.db.execute("SELECT package FROM main."+candidate.TABLE).fetchone()[0]
        self.assertEqual(stored,args["package_raw"])
        self.assertNotIn(self.f.raw,stored)
        self.assertIsNone(self.db.execute("SELECT name FROM sqlite_master WHERE name=?",(plain.TABLE,)).fetchone())
        self.assertFalse(candidate.execution_permitted())

    def test_wrong_key_even_with_new_pin(self):
        args=self.params()
        other=AESGCM.generate_key(bit_length=256)
        self.assertFalse(self.portable(dict(args,key=other,expected_key_sha256=candidate.key_pin(other)))[0])

    def test_modified_ciphertext_even_with_new_digest(self):
        args=self.params()
        raw=args["package_raw"]
        altered=raw[:-1]+bytes([raw[-1]^1])
        self.assertFalse(self.portable(dict(args,package_raw=altered,expected_package_sha256=_hash(altered)))[0])

    def test_wrong_external_anchors(self):
        args=self.params()
        for field in ("expected_package_sha256","expected_incident_sha256",
                      "expected_snapshot_sha256","expected_seal_sha256",
                      "archive_roster_pin","expected_key_sha256","federation_id"):
            self.assertFalse(self.portable(dict(args,**{field:"f"*64}))[0])

    def test_frame_truncation(self):
        args=self.params()
        for raw in (b"",args["package_raw"][:20],args["package_raw"][:-16]):
            self.assertFalse(self.portable(dict(args,package_raw=raw,expected_package_sha256=_hash(raw)))[0])

    def test_random_nonce_and_distinct_package_conflict(self):
        args=self.params()
        other=self.params()
        self.assertNotEqual(args["package_raw"],other["package_raw"])
        self.assertEqual(candidate.record(**args),(True,candidate.RECORDED))
        self.assertEqual(candidate.record(**other),(False,"ENCRYPTED_CUSTODY_CONFLICT"))

    def test_historical_verification_after_live_extension(self):
        args=self.params()
        self.assertEqual(candidate.record(**args),(True,candidate.RECORDED))
        self.f.f.f.f.advance()
        self.f.f.f.add(self.f.f.f.f.extract(self.f.f.f.f.f.params(b_changes=dict(head="e"*64))))
        self.assertEqual(candidate.inspect(**args),(True,candidate.PASS))
        self.assertEqual(self.portable(args),(True,candidate.PASS))

    def test_capture_changes_before_initial_record(self):
        args=self.params()
        self.f.f.f.f.advance()
        self.f.f.f.add(self.f.f.f.f.extract(self.f.f.f.f.f.params(b_changes=dict(head="e"*64))))
        self.assertEqual(candidate.record(**args),(False,"ENCRYPTED_CUSTODY_CAPTURE_DIVERGENCE"))

    def test_storage_tampering(self):
        args=self.params()
        self.assertTrue(candidate.record(**args)[0])
        self.db.execute("DROP TRIGGER main.rio_v304_no_update")
        self.db.execute("UPDATE main."+candidate.TABLE+" SET package=x'00'")
        self.db.commit()
        self.assertFalse(candidate.inspect(**args)[0])
        self.assertTrue(self.portable(args)[0])

    def test_capacity_fail_closed(self):
        with patch.object(candidate,"MAX_ARCHIVES",0):
            self.assertEqual(candidate.record(**self.params()),(False,"ENCRYPTED_CUSTODY_CAPACITY"))

    def test_caller_transaction_untouched(self):
        args=self.params()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.record(**args)[0])
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()

    def test_encryption_refuses_invalid_historical_seal(self):
        p=self.f.params(snapshot_sha256="f"*64)
        p.pop("db")
        with self.assertRaises(ValueError):
            candidate.seal(**p,key=self.key,expected_key_sha256=candidate.key_pin(self.key))
