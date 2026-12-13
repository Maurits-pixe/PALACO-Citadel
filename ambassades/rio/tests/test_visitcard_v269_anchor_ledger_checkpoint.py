"""Independent ledger checkpoint regression tests with disposable Ed25519 keys."""
import base64
import sqlite3
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import visitcard_v268_anchor_ledger_checkpoint as cp
import test_visitcard_v267_anchor_ledger as fixture
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class LedgerCheckpointTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.AnchorLedgerTests("test_genesis")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.private={n:Ed25519PrivateKey.generate() for n in ("checkpoint-a","checkpoint-b")}
        self.keys={n:k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
                   for n,k in self.private.items()}
        self.f.append()
        self.old_head=self.f.state()[1]
        self.backup=sqlite3.connect(":memory:")
        self.addCleanup(self.backup.close)
        self.db.backup(self.backup)
        self.f.append(1,2)
        self.f.append(2,3)
        self.entries,self.head=self.f.state()

    def sign(self,head=None,domain=cp.DOMAIN,payload=None):
        if payload is None:
            payload=cp.subject(identity=self.f.f.identity,head=self.head if head is None else head,
                transition_keys=self.f.f.keys,checkpoint_keys=self.keys)
        return dict(payload=payload,signatures={n:base64.urlsafe_b64encode(
            k.sign(domain+n.encode()+b"\x00"+_canonical(payload))).decode().rstrip("=")
            for n,k in self.private.items()})

    def config(self,env=None,**changes):
        env=self.sign() if env is None else env
        args=dict(identity=self.f.f.identity,transition_keys=self.f.f.keys,
            expected_transition_roster_sha256=cp.roster(self.f.f.keys),
            checkpoint_keys=self.keys,expected_checkpoint_roster_sha256=cp.roster(self.keys),
            checkpoint=env,expected_checkpoint_sha256=_digest(env),minimum_sequence=2,
            trusted_prefix_sha256=_digest(self.entries[:2]),
            trusted_end_sha256=self.entries[1]["entry_pin"],reserved_names=(),reserved_public_keys=())
        args.update(changes)
        return args

    def verify(self,env=None,db=None,**changes):
        target=self.db if db is None else db
        result=cp.inspect(db=target,**self.config(env,**changes))
        self.assertFalse(target.in_transaction)
        return result

    def test_authentic_four_distinct_keys(self):
        before=self.f.state()
        self.assertEqual(self.verify(),(True,"VERIFIED_INDEPENDENT_ANCHOR_LEDGER_CHECKPOINT_HOLD"))
        self.assertEqual(self.f.state(),before)

    def test_missing_signature(self):
        env=self.sign()
        del env["signatures"]["checkpoint-a"]
        self.assertFalse(self.verify(env)[0])

    def test_forged_signature(self):
        env=self.sign()
        env["signatures"]["checkpoint-a"]=base64.urlsafe_b64encode(bytes(64)).decode().rstrip("=")
        self.assertFalse(self.verify(env)[0])

    def test_cross_domain(self):
        self.assertFalse(self.verify(self.sign(domain=b"OTHER\x00"))[0])

    def test_wrong_checkpoint_pin(self):
        self.assertFalse(self.verify(expected_checkpoint_sha256="f"*64)[0])

    def test_wrong_roster_pins(self):
        for field in ("expected_checkpoint_roster_sha256","expected_transition_roster_sha256"):
            self.assertEqual(self.verify(**{field:"f"*64}),(False,"LEDGER_CHECKPOINT_ROSTER_DIVERGENCE"))

    def test_transition_name_reuse(self):
        keys={"anchor-a":self.keys["checkpoint-a"],"checkpoint-b":self.keys["checkpoint-b"]}
        self.assertEqual(self.verify(checkpoint_keys=keys,expected_checkpoint_roster_sha256=cp.roster(keys)),
            (False,"LEDGER_CHECKPOINT_WITNESS_REUSE"))

    def test_transition_key_reuse(self):
        keys=dict(self.keys,**{"checkpoint-a":self.f.f.keys["anchor-a"]})
        self.assertEqual(self.verify(checkpoint_keys=keys,expected_checkpoint_roster_sha256=cp.roster(keys)),
            (False,"LEDGER_CHECKPOINT_WITNESS_REUSE"))

    def test_reserved_name_and_key(self):
        self.assertEqual(self.verify(reserved_names=("checkpoint-a",)),(False,"LEDGER_CHECKPOINT_WITNESS_REUSE"))
        self.assertEqual(self.verify(reserved_public_keys=(self.keys["checkpoint-b"],)),
            (False,"LEDGER_CHECKPOINT_WITNESS_REUSE"))

    def test_invalid_reserved_key(self):
        self.assertEqual(self.verify(reserved_public_keys=(b"x",)),(False,"INVALID_LEDGER_CHECKPOINT_RESERVED_ROSTER"))

    def test_wrong_historical_prefix(self):
        self.assertEqual(self.verify(trusted_prefix_sha256="f"*64),
            (False,"LEDGER_CHECKPOINT_TRUSTED_PREFIX_DIVERGENCE"))

    def test_wrong_historical_end(self):
        self.assertEqual(self.verify(trusted_end_sha256="f"*64),
            (False,"LEDGER_CHECKPOINT_TRUSTED_PREFIX_DIVERGENCE"))

    def test_future_minimum(self):
        self.assertEqual(self.verify(minimum_sequence=4),(False,"LEDGER_CHECKPOINT_ROLLBACK"))

    def test_invalid_minimum(self):
        for bad in (True,-1,258,1.0,"2"):
            self.assertEqual(self.verify(minimum_sequence=bad),(False,"INVALID_LEDGER_CHECKPOINT"))

    def test_genesis_prefix(self):
        self.assertTrue(self.verify(minimum_sequence=0,trusted_prefix_sha256=_digest([]),
            trusted_end_sha256=cp.ZERO)[0])

    def test_exact_current_prefix(self):
        self.assertTrue(self.verify(minimum_sequence=3,trusted_prefix_sha256=_digest(self.entries),
            trusted_end_sha256=self.entries[-1]["entry_pin"])[0])

    def test_authentically_signed_old_checkpoint_on_current_database(self):
        self.assertFalse(self.verify(self.sign(head=self.old_head))[0])

    def test_restored_backup_against_new_minimum(self):
        self.assertEqual(self.verify(self.sign(head=self.old_head),db=self.backup),
            (False,"LEDGER_CHECKPOINT_ROLLBACK"))

    def test_authentically_signed_conflicting_head(self):
        head=list(self.head)
        head[2]="f"*64
        self.assertFalse(self.verify(self.sign(head=tuple(head)))[0])

    def test_caller_transaction_preserved(self):
        self.db.execute("BEGIN")
        try:
            self.assertEqual(cp.inspect(db=self.db,**self.config()),(False,"INVALID_LEDGER_CHECKPOINT_RUNTIME"))
            self.assertTrue(self.db.in_transaction)
            self.assertTrue(cp.verify_in_transaction(db=self.db,**self.config())[0])
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_execution_denied(self):
        self.assertFalse(cp.execution_permitted())
