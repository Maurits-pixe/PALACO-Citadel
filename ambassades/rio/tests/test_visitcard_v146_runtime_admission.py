import base64
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_visitcard_v141_marked_admission as fixture
import visitcard_v144_runtime_admission as current
import visitcard_v142_runtime_attestation as rt
import visitcard_v118_quarantine_gate as custody
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class RuntimeAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.MarkedAdmissionTests("test_marker_activation_idempotent")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.private={n:Ed25519PrivateKey.generate() for n in ("runtime-a","runtime-b")}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        self.config=dict(runtime_version=[14,4,0],release_sha256="c"*64,
            files={n:("source:"+n).encode() for n in rt.REQUIRED},
            minimum_version=[14,4,0],expected_release_sha256="c"*64,witness_keys=self.keys)
        self.sign()

    def sign(self):
        p=rt.subject(identity=self.f.identity,marker_pin=self.f.config["pin"],
            runtime_version=self.config["runtime_version"],release_sha256=self.config["release_sha256"],
            files=self.config["files"])
        envelope={"payload":p,"signatures":{
            n:base64.urlsafe_b64encode(k.sign(rt.DOMAIN+n.encode()+b"\x00"+
                _canonical(p))).rstrip(b"=").decode() for n,k in self.private.items()}}
        self.config.update(attestation=envelope,pinned_attestation_sha256=_digest(envelope))

    def verify(self,side_effect=None,**changes):
        args=dict(self.f.f.base.f.args,highwater=self.f.f.f.highwater,
            publication_admission=self.f.f.admission,admission_marker=self.f.config,
            runtime_attestation=self.config)
        args.update(changes)
        with patch.object(custody,"verify_rotated_attested_replay",
                return_value=(True,"TEST_REPLAY"),side_effect=side_effect):
            return current.verify_runtime_admitted_publication(**args)

    def test_authentic_runtime_admits(self):
        self.assertEqual(self.verify(),(False,"LEGACY_SOURCE_ROUTE_DISABLED"))
        self.assertEqual(self.f.f.counts(),(1,1,1))

    def test_all_five_legacy_routes_denied(self):
        self.f.test_all_four_legacy_routes_denied()
        self.assertEqual(self.f.verify(),(False,"LEGACY_RUNTIME_ROUTE_DISABLED"))

    def test_missing_runtime_evidence_denied(self):
        self.assertEqual(current._runtime_ok(self.f.identity,self.f.config,{}),
            (False,"RUNTIME_CONFIGURATION_INVALID"))
        self.assertEqual(self.f.f.counts(),(1,1,1))

    def test_exact_aggregate_budget(self):
        sizes=[2*1024*1024]*3+[1024*1024,1024*1024-1,1]
        self.config["files"]={n:b"x"*s for n,s in zip(rt.REQUIRED,sizes)}
        self.sign()
        self.assertEqual(sum(sizes),current.MAX_ADMISSION_MANIFEST_BYTES)
        self.assertTrue(current._runtime_ok(self.f.identity,self.f.config,self.config)[0])

    def test_aggregate_budget_plus_one(self):
        sizes=[2*1024*1024]*3+[1024*1024,1024*1024,1]
        self.config["files"]={n:b"x"*s for n,s in zip(rt.REQUIRED,sizes)}
        self.sign()
        self.assertEqual(current._runtime_ok(self.f.identity,self.f.config,self.config),(False,"RUNTIME_ADMISSION_BUDGET_EXCEEDED"))
        self.assertEqual(self.f.f.counts(),(1,1,1))

    def test_runtime_mutation_during_replay_rolls_back(self):
        def replay(**kwargs):
            self.config["files"][rt.REQUIRED[0]]+=b"!"
            return True,"TEST_REPLAY"
        self.assertTrue(current._runtime_ok(self.f.identity,self.f.config,self.config)[0])
        replay()
        self.assertEqual(current._runtime_ok(self.f.identity,self.f.config,self.config),(False,"RUNTIME_ATTESTATION_MISMATCH"))
        self.assertEqual(self.f.f.counts(),(1,1,1))
        self.assertFalse(self.f.db.in_transaction)

    def test_version_rollback_denied(self):
        self.config["minimum_version"]=[14,5,0]
        self.assertEqual(current._runtime_ok(self.f.identity,self.f.config,self.config),(False,"RUNTIME_VERSION_ROLLBACK"))

    def test_execution_denied(self):
        self.assertFalse(current.execution_permitted())
