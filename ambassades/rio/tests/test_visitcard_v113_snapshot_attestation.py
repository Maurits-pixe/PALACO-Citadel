import base64
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
from visitcard_v113_snapshot_attestation import (
    DOMAIN, subject, verify_attestation, verify_attested_replay, execution_permitted)
from visitcard_witness_enrollment import _canonical
from visitcard_v112_snapshot import ROLES
from visitcard_v74_trusted_time import _digest

class SnapshotAttestationTests(unittest.TestCase):
    def setUp(self):
        self.private={n:Ed25519PrivateKey.generate() for n in ("w1","w2")}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        self.args=dict(generation=0,checkpoint="a"*64,history_pin="b"*64,
            pins={r:str(i)*64 for i,r in enumerate(ROLES,1)})
        payload=subject(**self.args)
        self.signatures={n:base64.urlsafe_b64encode(
            k.sign(DOMAIN+n.encode()+b"\x00"+_canonical(payload))
            ).rstrip(b"=").decode() for n,k in self.private.items()}

    def verify(self,**changes):
        args=dict(self.args,signatures=self.signatures,witness_keys=self.keys)
        args.update(changes)
        return verify_attestation(**args)

    def test_authentic_dual_attestation(self):
        self.verify()

    def test_generation_replay_denied(self):
        with self.assertRaises(InvalidSignature):
            self.verify(generation=1)

    def test_checkpoint_substitution_denied(self):
        with self.assertRaises(InvalidSignature):
            self.verify(checkpoint="c"*64)

    def test_history_substitution_denied(self):
        with self.assertRaises(InvalidSignature):
            self.verify(history_pin="c"*64)

    def test_role_pin_substitution_denied(self):
        pins=dict(self.args["pins"])
        pins[ROLES[0]],pins[ROLES[1]]=pins[ROLES[1]],pins[ROLES[0]]
        with self.assertRaises(InvalidSignature):
            self.verify(pins=pins)

    def test_missing_signature_denied(self):
        with self.assertRaises(ValueError):
            self.verify(signatures={"w1":self.signatures["w1"]})

    def test_duplicate_witness_keys_denied(self):
        with self.assertRaises(ValueError):
            self.verify(witness_keys={"w1":self.keys["w1"],"w2":self.keys["w1"]})

    def test_boolean_generation_denied(self):
        with self.assertRaises(ValueError):
            self.verify(generation=False)

    def test_missing_generation_denied(self):
        entries=[{}]
        self.assertEqual(verify_attested_replay(succession={},checkpoints=entries,
            previous_checkpoints=[],pinned_previous_sha256=_digest([]),
            pinned_history_sha256=_digest(entries),snapshots_by_generation={},
            attestations_by_generation={},witness_keys=self.keys),
            (False,"SNAPSHOT_GENERATION_COVERAGE_INVALID"))

    def test_execution_denied(self):
        self.assertFalse(execution_permitted())
