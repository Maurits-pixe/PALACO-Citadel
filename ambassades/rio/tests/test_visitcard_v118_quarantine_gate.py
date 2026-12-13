import base64
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import visitcard_v118_quarantine_gate as gate
import test_visitcard_v117_snapshot_conflicts as fixture
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class QuarantineGateTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SnapshotConflictTests("test_authentic_equivocation")
        self.f.setUp()
        self.private={n:Ed25519PrivateKey.generate() for n in ("custody-a","custody-b")}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        self.params={"snapshot_succession":self.f.succession,
            "succession":{"initial_roster":{},"history":[]},
            "pinned_history_sha256":"a"*64}
        self.ledger=[]
        self.previous=[]
        self.sign()

    def sign(self):
        p=gate.subject(_digest(self.ledger),_digest(self.previous),
            self.f.succession["pinned_history_sha256"],
            self.params["pinned_history_sha256"],len(self.ledger))
        self.signatures={n:base64.urlsafe_b64encode(
            k.sign(gate.DOMAIN+n.encode()+b"\x00"+_canonical(p))
            ).rstrip(b"=").decode() for n,k in self.private.items()}

    def verify(self,calls=0,verdict=(True,"TEST_REPLAY")):
        with patch.object(gate,"verify_rotated_attested_replay",return_value=verdict) as replay:
            result=gate.verify_quarantine_replay(replay_parameters=self.params,
                ledger=self.ledger,previous_ledger=self.previous,
                pinned_ledger_sha256=_digest(self.ledger),
                pinned_previous_sha256=_digest(self.previous),
                custody_keys=self.keys,custody_signatures=self.signatures)
            self.assertEqual(replay.call_count,calls)
        return result

    def test_valid_empty_ledger_reaches_replay(self):
        self.assertEqual(self.verify(1),(True,"TEST_REPLAY"))

    def test_authentic_conflict_blocks_replay(self):
        self.ledger=[self.f.record]
        self.sign()
        self.assertEqual(self.verify(),(False,"AUTHENTIC_SNAPSHOT_CONFLICT_QUARANTINED"))

    def test_conflict_erasure_blocks_replay(self):
        self.previous=[self.f.record]
        self.sign()
        self.assertEqual(self.verify(),(False,"SNAPSHOT_CONFLICT_LEDGER_ROLLBACK_OR_FORK"))

    def test_missing_custody_signature(self):
        del self.signatures["custody-a"]
        self.assertEqual(self.verify(),(False,"INCIDENT_CUSTODY_QUORUM_INVALID"))

    def test_forged_custody_signature(self):
        self.signatures["custody-a"]=self.signatures["custody-b"]
        self.assertEqual(self.verify(),(False,"INVALID_INCIDENT_CUSTODY"))

    def test_history_substitution(self):
        self.params["pinned_history_sha256"]="b"*64
        self.assertEqual(self.verify(),(False,"INVALID_INCIDENT_CUSTODY"))

    def test_snapshot_witness_key_reuse(self):
        self.keys["custody-a"]=next(iter(self.f.private.values())).public_key().public_bytes_raw()
        self.assertEqual(self.verify(),(False,"INCIDENT_CUSTODY_KEY_REUSE"))

    def test_downstream_denial(self):
        self.assertEqual(self.verify(1,(False,"TEST_DENIAL")),(False,"TEST_DENIAL"))

    def test_execution_denied(self):
        self.assertFalse(gate.execution_permitted())
