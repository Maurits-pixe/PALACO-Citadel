"""Exercise real witness rotation, snapshot signatures and SQLite isolation.

Only the downstream v10.2 archive verifier is isolated; these tests do not
establish mock-free end-to-end cryptographic replay.
"""
import base64
import hashlib
import sqlite3
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import visitcard_v115_snapshot_replay as replay
import visitcard_v113_snapshot_attestation as attestation
import test_visitcard_v114_snapshot_succession as succession_fixture
from visitcard_v112_snapshot import ROLES
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class RotatedSnapshotReplayTests(unittest.TestCase):
    def setUp(self):
        f=succession_fixture.SnapshotSuccessionTests("test_valid_rotation")
        f.setUp()
        self.f=f
        self.checkpoints=[{"archive":{"pinned_checkpoint_sha256":c*64}}
                          for c in ("a","b")]
        self.history_pin=_digest(self.checkpoints)
        self.snapshot_succession=dict(initial_roster=f.initial,
            pinned_initial_sha256=_digest(f.initial),history=[f.event],
            previous_history=[],pinned_previous_sha256=_digest([]),
            pinned_history_sha256=_digest([f.event]),
            pinned_active_roster_sha256=_digest(succession_fixture.roster(f.new)))
        self.archive_succession={"initial_roster":{
            "archive-a":Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex(),
            "archive-b":Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()},
            "history":[]}
        self.snapshots={}
        self.attestations={}
        for generation,keys in enumerate((f.old,f.new)):
            self.snapshots[generation]={}
            for role in ROLES:
                db=sqlite3.connect(":memory:")
                try:
                    db.execute("CREATE TABLE evidence(generation INTEGER, role TEXT)")
                    db.execute("INSERT INTO evidence VALUES (?,?)",(generation,role))
                    db.commit()
                    self.snapshots[generation][role]=db.serialize()
                finally:
                    db.close()
            self.attestations[generation]=self.sign(generation,keys)

    def sign(self,generation,keys):
        pins={r:hashlib.sha256(b).hexdigest()
              for r,b in self.snapshots[generation].items()}
        p=attestation.subject(generation,
            self.checkpoints[generation]["archive"]["pinned_checkpoint_sha256"],
            self.history_pin,pins)
        signatures={n:base64.urlsafe_b64encode(
            k.sign(attestation.DOMAIN+n.encode()+b"\x00"+_canonical(p))
            ).rstrip(b"=").decode() for n,k in keys.items()}
        return {"pins":pins,"signatures":signatures}

    def downstream(self,**kwargs):
        self.opened=kwargs["trusted_runtime_by_generation"]
        self.assertEqual(set(self.opened),{0,1})
        for generation,runtime in self.opened.items():
            for role,db in runtime.items():
                self.assertEqual(db.execute("SELECT generation,role FROM evidence").fetchone(),
                                 (generation,role))
                self.assertEqual(db.execute("PRAGMA query_only").fetchone(),(1,))
        return self.downstream_verdict

    def verify(self,expected_calls=0,verdict=(True,"TEST_DOWNSTREAM_ONLY")):
        self.downstream_verdict=verdict
        with patch.object(replay,"verify_archive_replay",side_effect=self.downstream) as gate:
            result=replay.verify_rotated_attested_replay(
                succession=self.archive_succession,checkpoints=self.checkpoints,
                previous_checkpoints=[],pinned_previous_sha256=_digest([]),
                pinned_history_sha256=self.history_pin,
                snapshots_by_generation=self.snapshots,
                attestations_by_generation=self.attestations,
                snapshot_succession=self.snapshot_succession)
            self.assertEqual(gate.call_count,expected_calls)
        return result

    def test_authentic_two_generation_rotation(self):
        self.assertEqual(self.verify(1),(True,"TEST_DOWNSTREAM_ONLY"))
        for runtime in self.opened.values():
            for db in runtime.values():
                with self.assertRaises(sqlite3.ProgrammingError):
                    db.execute("SELECT 1")

    def test_retired_witness_cannot_attest_new_generation(self):
        self.attestations[1]=self.sign(1,self.f.old)
        self.assertFalse(self.verify()[0])

    def test_new_witness_cannot_rewrite_old_generation(self):
        self.attestations[0]=self.sign(0,self.f.new)
        self.assertFalse(self.verify()[0])

    def test_snapshot_substitution_denied(self):
        self.snapshots[1]["handoff_db"]=self.snapshots[0]["handoff_db"]
        self.assertFalse(self.verify()[0])

    def test_attestation_replay_denied(self):
        self.attestations[1]=self.attestations[0]
        self.assertFalse(self.verify()[0])

    def test_snapshot_roster_overlap_denied(self):
        self.archive_succession["initial_roster"]["archive-a"]=self.f.initial["a"]
        self.assertEqual(self.verify(),(False,"SNAPSHOT_WITNESS_REUSE"))

    def test_pinned_succession_fork_denied(self):
        alternative={n:Ed25519PrivateKey.generate() for n in self.f.new}
        original=self.f.event
        fork=self.f.transition(self.f.old,alternative,1,self.f.genesis)
        self.snapshot_succession.update(history=[fork],
            pinned_history_sha256=_digest([fork]),
            pinned_active_roster_sha256=_digest(succession_fixture.roster(alternative)),
            previous_history=[original],pinned_previous_sha256=_digest([original]))
        self.attestations[1]=self.sign(1,alternative)
        self.assertEqual(self.verify(),(False,"V114_SNAPSHOT_SUCCESSION_ROLLBACK_OR_FORK"))

    def test_downstream_denial_propagates(self):
        self.assertEqual(self.verify(1,(False,"TEST_DOWNSTREAM_DENIAL")),
                         (False,"TEST_DOWNSTREAM_DENIAL"))

    def test_missing_generation_denied(self):
        del self.snapshots[1]
        self.assertEqual(self.verify(),(False,"SNAPSHOT_GENERATION_COVERAGE_INVALID"))

    def test_execution_denied(self):
        self.assertFalse(replay.execution_permitted())
