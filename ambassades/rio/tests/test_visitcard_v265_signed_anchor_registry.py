"""Authenticated CAS registry integration regressions using disposable keys."""
import base64
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import visitcard_v264_signed_anchor_registry as registry
import visitcard_v262_signed_anchor_transition as signing
from visitcard_v254_historical_snapshot import capture
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class SignedRegistryTests(unittest.TestCase):
    def setUp(self):
        directory=tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path=str(Path(directory.name)/"signed.sqlite")
        self.db=sqlite3.connect(self.path,timeout=0)
        self.addCleanup(self.db.close)
        self.identity="a"*64
        self.private={n:Ed25519PrivateKey.generate() for n in ("anchor-a","anchor-b")}
        self.keys={n:k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
                   for n,k in self.private.items()}
        self.records=[{"generation":i} for i in range(3)]
        self.assertTrue(registry.initialize(db=self.db,identity=self.identity)[0])

    def config(self,previous=0,current=1,previous_transition=None,records=None):
        records=self.records if records is None else records
        args=dict(identity=self.identity,previous_count=previous,
            previous_sha256=_digest(self.records[:previous]),current_count=current,
            current_sha256=_digest(records[:current]),witness_keys=self.keys)
        payload=signing.subject(**args)
        env=dict(payload=payload,signatures={n:base64.urlsafe_b64encode(
            k.sign(signing.DOMAIN+n.encode()+b"\x00"+_canonical(payload))).decode().rstrip("=")
            for n,k in self.private.items()})
        return dict(args,snapshot=capture(records[:current]),transition=env,
            previous_transition_sha256=registry.GENESIS_TRANSITION if previous_transition is None else previous_transition,
            expected_transition_sha256=_digest(env),expected_roster_sha256=signing.roster(self.keys),
            reserved_names=(),reserved_public_keys=())

    def advance(self,config,db=None):
        return registry.advance(db=self.db if db is None else db,**config)

    def state(self):
        self.assertFalse(self.db.in_transaction)
        return registry._read(self.db,self.identity)

    def accepted(self,config):
        self.assertEqual(self.advance(config),(True,"SIGNED_ANCHOR_ADVANCED_HOLD"))
        self.assertEqual(self.state(),(config["current_count"],config["current_sha256"],
            config["expected_transition_sha256"],_canonical(config["transition"])))

    def test_genesis(self):
        self.assertEqual(self.state(),(0,registry.GENESIS,registry.GENESIS_TRANSITION,b""))

    def test_signed_successive_transitions(self):
        a=self.config()
        self.accepted(a)
        self.accepted(self.config(1,3,a["expected_transition_sha256"]))

    def test_missing_signature(self):
        before=self.state()
        args=self.config()
        del args["transition"]["signatures"]["anchor-a"]
        args["expected_transition_sha256"]=_digest(args["transition"])
        self.assertFalse(self.advance(args)[0])
        self.assertEqual(self.state(),before)

    def test_forged_signature(self):
        before=self.state()
        args=self.config()
        args["transition"]["signatures"]["anchor-b"]=base64.urlsafe_b64encode(bytes(64)).decode().rstrip("=")
        args["expected_transition_sha256"]=_digest(args["transition"])
        self.assertFalse(self.advance(args)[0])
        self.assertEqual(self.state(),before)

    def test_stale_writer(self):
        a,b=self.config(),self.config(0,3)
        self.accepted(a)
        before=self.state()
        self.assertEqual(self.advance(b),(False,"SIGNED_ANCHOR_PREDECESSOR_DIVERGENCE"))
        self.assertEqual(self.state(),before)

    def test_wrong_predecessor_receipt(self):
        a=self.config()
        self.accepted(a)
        before=self.state()
        self.assertEqual(self.advance(self.config(1,2,"f"*64)),
            (False,"SIGNED_ANCHOR_PREDECESSOR_DIVERGENCE"))
        self.assertEqual(self.state(),before)

    def test_signed_conflicting_history(self):
        a=self.config()
        self.accepted(a)
        before=self.state()
        changed=[{"generation":99}]+self.records[1:]
        self.assertEqual(self.advance(self.config(1,3,a["expected_transition_sha256"],changed)),
            (False,"HISTORICAL_SNAPSHOT_TRUSTED_PREFIX_DIVERGENCE"))
        self.assertEqual(self.state(),before)

    def test_receipt_corruption(self):
        a=self.config()
        self.accepted(a)
        self.db.execute("UPDATE main."+registry.TABLE+" SET receipt=?",(b"corrupt",))
        self.db.commit()
        self.assertEqual(self.advance(self.config(1,2,a["expected_transition_sha256"])),
            (False,"INVALID_SIGNED_ANCHOR_REGISTRY"))
        self.assertFalse(self.db.in_transaction)

    def test_reinitialize_preserves_state(self):
        self.accepted(self.config())
        before=self.state()
        self.assertTrue(registry.initialize(db=self.db,identity=self.identity)[0])
        self.assertEqual(self.state(),before)

    def test_reopen(self):
        a=self.config()
        self.accepted(a)
        other=sqlite3.connect(self.path,timeout=0)
        self.addCleanup(other.close)
        self.assertEqual(registry._read(other,self.identity),self.state())
        self.assertTrue(self.advance(self.config(1,3,a["expected_transition_sha256"]),other)[0])
        self.assertEqual(self.state()[0],3)

    def test_competing_connection(self):
        other=sqlite3.connect(self.path,timeout=0)
        self.addCleanup(other.close)
        args=self.config()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.assertFalse(self.advance(args,other)[0])
            self.assertFalse(other.in_transaction)
        finally:
            self.db.rollback()
        self.assertTrue(self.advance(args,other)[0])

    def test_caller_transaction_preserved(self):
        args=self.config()
        self.db.execute("BEGIN")
        try:
            self.assertEqual(self.advance(args),(False,"INVALID_SIGNED_ANCHOR_RUNTIME"))
            self.assertTrue(self.db.in_transaction)
        finally:
            self.db.rollback()

    def test_update_abort(self):
        before=self.state()
        self.db.execute("CREATE TRIGGER reject_update BEFORE UPDATE ON "+registry.TABLE+
            " BEGIN SELECT RAISE(ABORT,'test failure'); END")
        self.db.commit()
        self.assertFalse(self.advance(self.config())[0])
        self.assertEqual(self.state(),before)

    def test_readback_failure(self):
        before=self.state()
        with patch.object(registry,"_read",return_value=before):
            self.assertEqual(self.advance(self.config()),(False,"SIGNED_ANCHOR_CAS_DIVERGENCE"))
        self.assertEqual(self.state(),before)

    def test_mutation_after_verification(self):
        before=self.state()
        args=self.config()
        original=registry.verify_transition
        def verify(**kwargs):
            result=original(**kwargs)
            kwargs["transition"]["payload"]["scope"]="changed"
            return result
        with patch.object(registry,"verify_transition",side_effect=verify):
            self.assertEqual(self.advance(args),(False,"SIGNED_ANCHOR_RECEIPT_DIVERGENCE"))
        self.assertEqual(self.state(),before)

    def test_execution_denied(self):
        self.assertFalse(registry.execution_permitted())
