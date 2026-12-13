"""Historical rotation continuity with real encrypted archives and signatures."""
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import test_visitcard_v306_key_rotation as prior
import visitcard_v306_key_rotation as rotation
import visitcard_v304_encrypted_custody as storage
import visitcard_v307_rotation_ledger as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical


class RotationLedgerTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.KeyRotationTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.original=self.f.params()
        self.assertEqual(rotation.record(**self.original),(True,rotation.RECORDED))
        self.private={n:Ed25519PrivateKey.generate() for n in ("rotation-ledger1","rotation-ledger2")}
        self.entries=((self.original["incident_pin"],self.original["new_package_pin"],
                       self.original["proof_pin"],self.original["ledger"]["expected_checkpoint_sha256"]),)

    def params(self,ledger=None,previous=(),**changes):
        ledger=dict(self.original["ledger"] if ledger is None else ledger)
        ledger.pop("db",None)
        keys={n:k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
              for n,k in self.private.items()}
        p=candidate.subject(federation_id=ledger["federation_id"],entries=self.entries,
            previous_entries=previous,ledger_head=ledger["expected_head"],
            ledger_checkpoint_pin=ledger["expected_checkpoint_sha256"],
            recovery_roster_pin=self.original["recovery_roster_pin"],witness_keys=keys)
        p.update(changes)
        raw=_canonical(sign(p,self.private,candidate.DOMAIN))
        return dict(db=self.db,ledger=ledger,entries=self.entries,previous_entries=previous,
            expected_set_sha256=candidate.set_pin(self.entries),
            expected_previous_set_sha256=candidate.set_pin(previous),
            historical_checkpoints={self.entries[0][3]:self.original["ledger"]["checkpoint_raw"]} if self.entries else {},
            rotation_keys={self.f.new_pin:self.f.new} if self.entries else {},
            recovery_keys=self.original["recovery_keys"],
            recovery_roster_pin=self.original["recovery_roster_pin"],witness_keys=keys,
            witness_roster_pin=roster(keys),checkpoint_raw=raw,expected_checkpoint_sha256=_hash(raw))

    def test_real_historical_replay(self):
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))
        self.assertFalse(candidate.execution_permitted())

    def test_later_key_generation_preserves_old_rotation(self):
        self.f.f.append("RETIRE",self.f.new_pin)
        new=storage.key_pin(AESGCM.generate_key(bit_length=256))
        self.f.f.append("ACTIVATE",new)
        ledger=self.f.f.params(active=new)
        self.assertEqual(candidate.inspect(**self.params(ledger=ledger,previous=self.entries)),
                         (True,candidate.PASS))
        self.assertEqual(self.f.f.events[-1],ledger["events"][-1])

    def test_deleted_rotation_detected(self):
        args=self.params(previous=self.entries)
        self.db.execute("DROP TRIGGER main.rio_v306_no_delete")
        self.db.execute("DELETE FROM main."+rotation.TABLE)
        self.db.commit()
        self.assertEqual(candidate.inspect(**args),(False,"ROTATION_LEDGER_COUNT_DIVERGENCE"))

    def test_unanchored_existing_rotation(self):
        self.entries=()
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_modified_proof_detected(self):
        args=self.params()
        self.db.execute("DROP TRIGGER main.rio_v306_no_update")
        self.db.execute("UPDATE main."+rotation.TABLE+" SET proof=x'00'")
        self.db.commit()
        self.assertFalse(candidate.inspect(**args)[0])

    def test_missing_original_ciphertext(self):
        args=self.params()
        self.db.execute("DROP TRIGGER main.rio_v304_no_delete")
        self.db.execute("DELETE FROM main."+storage.TABLE)
        self.db.commit()
        self.assertFalse(candidate.inspect(**args)[0])

    def test_historical_checkpoint_missing_or_modified(self):
        args=self.params()
        self.assertFalse(candidate.inspect(**dict(args,historical_checkpoints={}))[0])
        self.assertFalse(candidate.inspect(**dict(args,historical_checkpoints={self.entries[0][3]:b"{}"}))[0])

    def test_wrong_rotation_key(self):
        args=self.params()
        self.assertFalse(candidate.inspect(**dict(args,rotation_keys={self.f.new_pin:b"x"*32}))[0])

    def test_checkpoint_witness_cannot_be_recovery_pair(self):
        self.private=self.f.private
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_checkpoint_witness_cannot_be_custody_pair(self):
        self.private=self.f.f.private
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_wrong_external_anchors(self):
        args=self.params()
        for field in ("expected_set_sha256","expected_previous_set_sha256",
                      "expected_checkpoint_sha256","witness_roster_pin"):
            self.assertFalse(candidate.inspect(**dict(args,**{field:"f"*64}))[0])

    def test_signed_false_checkpoint(self):
        self.assertFalse(candidate.inspect(**self.params(count=2))[0])

    def test_caller_transaction_untouched(self):
        args=self.params()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.inspect(**args)[0])
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(candidate.verify_in_transaction(**args),(True,candidate.PASS))
        self.db.rollback()
