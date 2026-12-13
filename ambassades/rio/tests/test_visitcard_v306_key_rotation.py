"""Real original and re-encrypted historical archive, independent signed proof."""
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import test_visitcard_v305_encrypted_archive_ledger as prior
import visitcard_v304_encrypted_custody as storage
import visitcard_v306_key_rotation as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical


class KeyRotationTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.EncryptedArchiveLedgerTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.new=AESGCM.generate_key(bit_length=256)
        self.new_pin=storage.key_pin(self.new)
        self.f.append("RETIRE",self.f.key)
        self.f.append("ACTIVATE",self.new_pin)
        self.private={n:Ed25519PrivateKey.generate() for n in ("rotation1","rotation2")}
        p=self.f.f.f.params()
        p.pop("db")
        p.update(key=self.new,expected_key_sha256=self.new_pin)
        self.raw,self.digest=storage.seal(**p)

    def params(self,ledger=None,**changes):
        ledger=dict(self.f.params(active=self.new_pin) if ledger is None else ledger)
        ledger.pop("db",None)
        keys={n:k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
              for n,k in self.private.items()}
        incident=self.f.binding["incident_sha256"]
        attestation=storage.live_receipt(self.db,incident)
        p=candidate.subject(federation_id=ledger["federation_id"],
            binding=dict(self.f.binding,key_sha256=self.f.key),
            new_key_pin=self.new_pin,new_package_pin=self.digest,
            ledger_head=ledger["expected_head"],checkpoint_pin=ledger["expected_checkpoint_sha256"],
            ledger_set_pin=ledger["expected_set_sha256"],attestation_pin=_hash(attestation),
            recovery_keys=keys)
        p.update(changes)
        raw=_canonical(sign(p,self.private,candidate.DOMAIN))
        return dict(db=self.db,ledger=ledger,incident_pin=incident,new_package_raw=self.raw,
            new_package_pin=self.digest,new_key=self.new,recovery_keys=keys,
            recovery_roster_pin=roster(keys),proof_raw=raw,proof_pin=_hash(raw))

    def test_record_inspect_and_original_preserved(self):
        args=self.params()
        self.assertEqual(candidate.record(**args),(True,candidate.RECORDED))
        self.assertEqual(candidate.inspect(**args),(True,candidate.PASS))
        self.assertEqual(candidate.record(**args),(True,candidate.ALREADY))
        self.assertEqual(storage._stored(self.db,args["incident_pin"])[1],self.f.args["package_raw"])
        self.assertFalse(candidate.execution_permitted())

    def test_wrong_new_key(self):
        self.assertFalse(candidate.record(**dict(self.params(),new_key=self.f.args["key"]))[0])

    def test_modified_ciphertext(self):
        raw=self.raw[:-1]+bytes([self.raw[-1]^1])
        self.assertFalse(candidate.record(**dict(self.params(),new_package_raw=raw,
                                                new_package_pin=_hash(raw)))[0])

    def test_source_checkpoint_pin(self):
        a=self.params()
        a["ledger"]["expected_checkpoint_sha256"]="f"*64
        self.assertFalse(candidate.record(**a)[0])

    def test_false_signed_rotation_subject(self):
        self.assertFalse(candidate.record(**self.params(ledger_head_sha256="e"*64))[0])

    def test_recovery_cannot_reuse_archive(self):
        self.private=self.f.f.f.private
        self.assertFalse(candidate.record(**self.params())[0])

    def test_recovery_cannot_reuse_custody(self):
        self.private=self.f.private
        self.assertFalse(candidate.record(**self.params())[0])

    def test_recovery_cannot_reuse_attestor(self):
        self.private=self.f.f.f.f.private
        self.assertFalse(candidate.record(**self.params())[0])

    def test_no_active_new_key(self):
        self.f.events.pop()
        self.assertFalse(candidate.record(**self.params(ledger=self.f.params()))[0])

    def test_conflicting_second_candidate(self):
        a=self.params()
        self.assertTrue(candidate.record(**a)[0])
        p=self.f.f.f.params()
        p.pop("db")
        self.raw,self.digest=storage.seal(**p,key=self.new,expected_key_sha256=self.new_pin)
        self.assertEqual(candidate.record(**self.params()),(False,"KEY_ROTATION_CANDIDATE_CONFLICT"))
        self.assertEqual(candidate.inspect(**a),(True,candidate.PASS))

    def test_missing_original_refused(self):
        a=self.params()
        self.assertTrue(candidate.record(**a)[0])
        self.db.execute("DROP TRIGGER main.rio_v304_no_delete")
        self.db.execute("DELETE FROM main."+storage.TABLE)
        self.db.commit()
        self.assertFalse(candidate.inspect(**a)[0])

    def test_capacity_fail_closed(self):
        with patch.object(candidate,"MAX_ARCHIVES",0):
            self.assertEqual(candidate.record(**self.params()),(False,"KEY_ROTATION_CAPACITY"))

    def test_caller_transaction_untouched(self):
        a=self.params()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.record(**a)[0])
        self.assertTrue(self.db.in_transaction)
        self.db.rollback()
