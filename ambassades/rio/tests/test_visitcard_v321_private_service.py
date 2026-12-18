"""Private file-backed service with real signed runtime and synthetic keys."""
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
import test_visitcard_v320_exclusive_runtime as prior
import test_visitcard_v310_authority_succession as helpers
import test_visitcard_v308_recovery_succession as public
import visitcard_v320_exclusive_runtime as runtime
import visitcard_v319_runtime_enforcement as old
import visitcard_v321_private_service as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_witness_enrollment import _canonical


class PrivateServiceTests(unittest.TestCase):
    def setUp(self):
        self.f=prior.ExclusiveRuntimeTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.f.activate()
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.path=self.root/candidate.DB
        db=sqlite3.connect(self.path)
        try:
            self.f.db.backup(db)
        finally:
            db.close()
        self.path.chmod(0o600)
        self.lock=self.root/candidate.LOCK
        self.lock.touch(mode=0o600)
        self.lock.chmod(0o600)
        self.private=helpers.pair("service321")

    def args(self,count=0,head=old.ZERO):
        a=self.f.args(count,head)
        a.pop("db")
        keys=public.public(self.private)
        return dict(directory=str(self.root),args=a,expected_activation_sha256=self.f.pin,
                    service_keys=keys,service_roster_pin=roster(keys))

    def signed(self,**changes):
        a=self.args()
        p=candidate.prepare(**a)
        p.update(changes)
        raw=_canonical(sign(p,self.private,candidate.DOMAIN))
        return dict(a,attestation_raw=raw,expected_attestation_sha256=_hash(raw))

    def write(self,a):
        raw=self.f.event()
        cfg=a["args"]
        p=runtime.permit_subject(activation_pin=self.f.pin,
            federation_id=cfg["config"]["publication"]["config"]["source"]["config"]["ledger"]["federation_id"],
            sequence=1,previous_head=old.ZERO,kind="ISSUE",event_pin=_hash(raw),
            publication_head=cfg["config"]["publication"]["expected_head"],writer_keys=cfg["writer_keys"])
        permit=_canonical(sign(p,self.f.writer,runtime.WRITE))
        return candidate.record(**a,kind="ISSUE",raw=raw,expected_sha256=_hash(raw),
            permit_raw=permit,expected_permit_sha256=_hash(permit))

    def test_service_write_and_reopen(self):
        a=self.signed()
        self.assertEqual(candidate.inspect(**a),(True,candidate.PASS))
        ok,status,end=self.write(a)
        self.assertEqual((ok,status),(True,old.ISSUED))
        a["args"]=self.args(1,end)["args"]
        self.assertEqual(candidate.inspect(**a),(True,candidate.PASS))
        self.assertFalse(candidate.execution_permitted())

    def test_wrong_attestation_pin(self):
        self.assertFalse(candidate.inspect(**dict(self.signed(),expected_attestation_sha256="f"*64))[0])

    def test_signed_false_authorization(self):
        self.assertFalse(candidate.inspect(**self.signed(authorization="ALLOW"))[0])

    def test_directory_permissions(self):
        a=self.signed()
        self.root.chmod(0o755)
        self.assertFalse(candidate.inspect(**a)[0])

    def test_database_permissions(self):
        a=self.signed()
        self.path.chmod(0o644)
        self.assertFalse(candidate.inspect(**a)[0])

    def test_lock_permissions(self):
        a=self.signed()
        self.lock.chmod(0o644)
        self.assertFalse(candidate.inspect(**a)[0])

    def test_symlink_database(self):
        a=self.signed()
        target=self.root/"other"
        self.path.rename(target)
        self.path.symlink_to(target)
        self.assertFalse(candidate.inspect(**a)[0])

    def test_database_inode_replacement(self):
        a=self.signed()
        target=self.root/"other"
        self.path.rename(target)
        self.path.write_bytes(target.read_bytes())
        self.path.chmod(0o600)
        self.assertFalse(candidate.inspect(**a)[0])

    def test_unsafe_sidecar(self):
        a=self.signed()
        (self.root/(candidate.DB+"-wal")).symlink_to(self.path)
        self.assertFalse(candidate.inspect(**a)[0])

    def test_lock_contention(self):
        a=self.signed()
        with candidate._session(str(self.root)):
            self.assertFalse(candidate.inspect(**a)[0])
        self.assertEqual(candidate.inspect(**a),(True,candidate.PASS))

    def test_writer_cannot_be_service_witness(self):
        self.private=self.f.writer
        with self.assertRaises(ValueError):
            candidate.prepare(**self.args())

    def test_caller_sql_or_connection_refused(self):
        a=self.signed()
        a["args"]["sql"]="SELECT 1"
        self.assertFalse(candidate.inspect(**a)[0])

    def test_unrelated_connection_cannot_use_ordinary_writer(self):
        a=self.signed()
        raw=self.f.event()
        db=sqlite3.connect(self.path,isolation_level=None)
        try:
            cfg=dict(self.f.f.args(),db=db)
            self.assertFalse(old.record(**cfg,kind="ISSUE",raw=raw,expected_sha256=_hash(raw))[0])
        finally:
            db.close()
        self.assertEqual(candidate.inspect(**a),(True,candidate.PASS))
