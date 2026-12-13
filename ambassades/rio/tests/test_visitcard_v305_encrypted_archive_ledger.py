"""Signed key lifecycle and real encrypted historical archive replay."""
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import test_visitcard_v304_encrypted_custody as prior
import visitcard_v304_encrypted_custody as storage
import visitcard_v305_encrypted_archive_ledger as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash,ZERO
from visitcard_witness_enrollment import _canonical


class EncryptedArchiveLedgerTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.EncryptedCustodyTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.args=self.f.params()
        self.db=self.args["db"]
        self.assertEqual(storage.record(**self.args),(True,storage.RECORDED))
        self.private={n:Ed25519PrivateKey.generate() for n in ("custody1","custody2")}
        self.keys={n:k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
                   for n,k in self.private.items()}
        self.key=self.args["expected_key_sha256"]
        self.binding=dict(incident_sha256=self.args["expected_incident_sha256"],
            package_sha256=self.args["expected_package_sha256"],
            snapshot_sha256=self.args["expected_snapshot_sha256"],
            seal_sha256=self.args["expected_seal_sha256"])
        self.events=[]
        self.append("ACTIVATE",self.key)
        self.append("BIND",self.key,self.binding)

    def append(self,action,key,binding=None,**changes):
        p=candidate.subject(federation_id=self.args["federation_id"],
            sequence=len(self.events)+1,previous_pin=_hash(self.events[-1]) if self.events else ZERO,
            action=action,key_sha256=key,binding=binding,custody_keys=self.keys,
            archive_roster_pin=self.args["archive_roster_pin"])
        p.update(changes)
        self.events.append(_canonical(sign(p,self.private,candidate.DOMAIN)))

    def replay_args(self):
        return dict(federation_id=self.args["federation_id"],events=tuple(self.events),
            expected_count=len(self.events),expected_head=_hash(self.events[-1]),
            minimum_count=1,trusted_prefix_head=_hash(self.events[0]),custody_keys=self.keys,
            custody_roster_pin=roster(self.keys),archive_keys=self.args["archive_keys"],
            archive_roster_pin=self.args["archive_roster_pin"])

    def params(self,active=None,**changes):
        a=self.replay_args()
        bindings={self.binding["incident_sha256"]:dict(self.binding,key_sha256=self.key)}
        p=candidate.checkpoint_subject(federation_id=a["federation_id"],count=a["expected_count"],
            head=a["expected_head"],minimum_count=a["minimum_count"],
            trusted_prefix_head=a["trusted_prefix_head"],bindings=bindings,
            active_key=self.key if active is None else active,custody_keys=self.keys,
            archive_roster_pin=a["archive_roster_pin"])
        p.update(changes)
        raw=_canonical(sign(p,self.private,candidate.CHECKPOINT_DOMAIN))
        return dict(a,db=self.db,decryption_keys={self.key:self.args["key"]},checkpoint_raw=raw,
            expected_checkpoint_sha256=_hash(raw),expected_set_sha256=candidate.set_pin(bindings))

    def test_exact_ledger_and_real_portable_replay(self):
        self.assertEqual(candidate.inspect(**self.params()),(True,candidate.PASS))
        self.assertFalse(candidate.execution_permitted())
        self.assertFalse(self.db.in_transaction)

    def test_retired_key_remains_historical_only(self):
        self.append("RETIRE",self.key)
        new=storage.key_pin(AESGCM.generate_key(bit_length=256))
        self.append("ACTIVATE",new)
        self.assertEqual(candidate.inspect(**self.params(active=new)),(True,candidate.PASS))
        self.assertEqual(candidate.replay(**self.replay_args())[1],new)

    def test_retired_key_cannot_bind(self):
        self.append("RETIRE",self.key)
        self.append("BIND",self.key,self.binding)
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_retired_key_cannot_reactivate(self):
        self.append("RETIRE",self.key)
        self.append("ACTIVATE",self.key)
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_duplicate_binding_refused(self):
        self.append("BIND",self.key,self.binding)
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_two_active_keys_refused(self):
        self.append("ACTIVATE","e"*64)
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_wrong_predecessor_refused(self):
        self.append("RETIRE",self.key,previous_sha256="e"*64)
        self.assertFalse(candidate.inspect(**self.params())[0])

    def test_wrong_external_pins(self):
        args=self.params()
        for field in ("expected_head","trusted_prefix_head","expected_checkpoint_sha256",
                      "expected_set_sha256","custody_roster_pin","archive_roster_pin"):
            self.assertFalse(candidate.inspect(**dict(args,**{field:"e"*64}))[0])

    def test_historical_key_missing_or_wrong(self):
        args=self.params()
        self.assertFalse(candidate.inspect(**dict(args,decryption_keys={}))[0])
        self.assertFalse(candidate.inspect(**dict(args,decryption_keys={self.key:b"x"*32}))[0])

    def test_signed_false_checkpoint_refused(self):
        self.assertFalse(candidate.inspect(**self.params(archive_count=2))[0])

    def test_deleted_ciphertext_detected(self):
        args=self.params()
        self.db.execute("DROP TRIGGER main.rio_v304_no_delete")
        self.db.execute("DELETE FROM main."+storage.TABLE)
        self.db.commit()
        self.assertFalse(candidate.inspect(**args)[0])

    def test_modified_ciphertext_detected(self):
        args=self.params()
        self.db.execute("DROP TRIGGER main.rio_v304_no_update")
        self.db.execute("UPDATE main."+storage.TABLE+" SET package=x'00'")
        self.db.commit()
        self.assertFalse(candidate.inspect(**args)[0])

    def test_missing_original_receipt_detected(self):
        args=self.params()
        self.db.execute("DROP TRIGGER main.rio_v302_no_delete")
        self.db.execute("DELETE FROM main.rio_v302_reconciliation_receipts")
        self.db.commit()
        self.assertFalse(candidate.inspect(**args)[0])

    def test_caller_transaction_untouched(self):
        args=self.params()
        self.db.execute("BEGIN")
        self.assertFalse(candidate.inspect(**args)[0])
        self.assertTrue(self.db.in_transaction)
        self.assertEqual(candidate.verify_in_transaction(**args),(True,candidate.PASS))
        self.db.rollback()
