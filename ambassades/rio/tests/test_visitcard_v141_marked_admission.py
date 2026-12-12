import base64
import sqlite3
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_visitcard_v137_admission as fixture
import visitcard_v139_admission_marker as marker
import visitcard_v140_marked_admission as current
import visitcard_v136_atomic_admission as v136
import visitcard_v130_atomic_publication as v130
import visitcard_v128_atomic_highwater as v128
import visitcard_v124_receipt_consumption as v124
import visitcard_v118_quarantine_gate as custody
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class MarkedAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.AdmissionTests("test_complete_history_admits_next_consumption")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.db=self.f.db
        self.identity=self.f.base.f.identity
        self.private={n:Ed25519PrivateKey.generate() for n in ("marker-a","marker-b")}
        keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        payload=marker.subject(self.identity)
        envelope={"payload":payload,"signatures":{
            n:base64.urlsafe_b64encode(k.sign(marker.DOMAIN+n.encode()+b"\x00"+
                _canonical(payload))).rstrip(b"=").decode()
            for n,k in self.private.items()}}
        self.config=dict(marker=envelope,keys=keys,pin=_digest(envelope))
        self.assertEqual(marker.activate(db=self.db,identity=self.identity,**self.config),
            (True,"MARKER_ACTIVATED_HOLD"))

    def verify(self,**changes):
        args=dict(self.f.base.f.args,highwater=self.f.f.highwater,
                  publication_admission=self.f.admission,admission_marker=self.config)
        args.update(changes)
        with patch.object(custody,"verify_rotated_attested_replay",
                return_value=(True,"TEST_REPLAY")):
            return current.verify_marked_publication(**args)

    def test_authentic_marker_alone_no_longer_admits(self):
        self.assertEqual(self.verify(),(False,"LEGACY_RUNTIME_ROUTE_DISABLED"))
        self.assertEqual(self.f.counts(),(1,1,1))

    def test_marker_activation_idempotent(self):
        self.assertEqual(marker.activate(db=self.db,identity=self.identity,**self.config),
            (True,"MARKER_ALREADY_ACTIVE_HOLD"))

    def test_all_four_legacy_routes_denied(self):
        args=dict(self.f.base.f.args)
        for fn,extra in (
            (v124.verify_and_consume,{}),
            (v128.verify_highwater_and_consume,dict(highwater=self.f.f.highwater)),
            (v130.verify_and_enqueue_publication,dict(highwater=self.f.f.highwater)),
            (v136.verify_admitted_publication,dict(highwater=self.f.f.highwater,
                publication_admission=self.f.admission))):
            with self.subTest(route=fn.__module__):
                self.assertEqual(fn(**args,**extra),(False,"LEGACY_CONSUMPTION_ROUTE_DISABLED"))
        self.assertEqual(self.f.counts(),(1,1,1))

    def test_missing_marker_denied(self):
        self.db.execute("DROP TABLE rio_v136_admission_required")
        self.db.commit()
        self.assertFalse(self.verify()[0])
        self.assertEqual(self.f.counts(),(1,1,1))

    def test_forged_marker_denied(self):
        envelope=self.config["marker"]
        envelope["signatures"]["marker-a"]=envelope["signatures"]["marker-b"]
        self.config["pin"]=_digest(envelope)
        self.assertFalse(self.verify()[0])

    def test_wrong_marker_pin_denied(self):
        self.config["pin"]="0"*64
        self.assertFalse(self.verify()[0])

    def test_wrong_identity_denied(self):
        self.assertFalse(marker.inspect(db=self.db,identity="f"*64,**self.config)[0])

    def test_marker_reopen(self):
        other=sqlite3.connect(self.f.base.f.f.r.path)
        try:
            self.assertEqual(marker.inspect(db=other,identity=self.identity,**self.config),
                (True,"VERIFIED_ADMISSION_MARKER_HOLD"))
        finally:
            other.close()

    def test_marker_update_delete_denied(self):
        for sql in ("UPDATE rio_v136_admission_required SET marker_json='{}'",
                    "DELETE FROM rio_v136_admission_required"):
            with self.assertRaises(sqlite3.IntegrityError):
                self.db.execute(sql)
            self.db.rollback()

    def test_execution_denied(self):
        self.assertFalse(marker.execution_permitted())
        self.assertFalse(current.execution_permitted())
