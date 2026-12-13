"""Signed anchor transition regressions with disposable Ed25519 keys."""
import base64
import unittest
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
import visitcard_v262_signed_anchor_transition as transition
from visitcard_v254_historical_snapshot import capture
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class SignedAnchorTransitionTests(unittest.TestCase):
    def setUp(self):
        self.private={name:Ed25519PrivateKey.generate() for name in ("anchor-a","anchor-b")}
        self.keys={n:k.public_key().public_bytes(Encoding.Raw,PublicFormat.Raw)
                   for n,k in self.private.items()}
        self.records=[{"generation":i} for i in range(3)]
        self.args=dict(identity="a"*64,previous_count=2,previous_sha256=_digest(self.records[:2]),
            current_count=3,current_sha256=_digest(self.records),witness_keys=self.keys)
        self.snapshot=capture(self.records)

    def signed(self,payload=None,domain=transition.DOMAIN):
        payload=transition.subject(**self.args) if payload is None else payload
        return dict(payload=payload,signatures={n:base64.urlsafe_b64encode(
            k.sign(domain+n.encode()+b"\x00"+_canonical(payload))).decode().rstrip("=")
            for n,k in self.private.items()})

    def verify(self,env=None,**changes):
        env=self.signed() if env is None else env
        args=dict(self.args,snapshot=self.snapshot,transition=env,
            expected_transition_sha256=_digest(env),expected_roster_sha256=transition.roster(self.keys),
            reserved_names=(),reserved_public_keys=())
        args.update(changes)
        return transition.inspect(**args)

    def test_authentic_dual_signature(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_SIGNED_ANCHOR_TRANSITION_HOLD"))

    def test_missing_signature(self):
        env=self.signed()
        del env["signatures"]["anchor-a"]
        self.assertFalse(self.verify(env)[0])

    def test_forged_signature(self):
        env=self.signed()
        env["signatures"]["anchor-b"]=base64.urlsafe_b64encode(bytes(64)).decode().rstrip("=")
        self.assertFalse(self.verify(env)[0])

    def test_swapped_signatures(self):
        env=self.signed()
        s=env["signatures"]
        s["anchor-a"],s["anchor-b"]=s["anchor-b"],s["anchor-a"]
        self.assertFalse(self.verify(env)[0])

    def test_cross_domain_signature(self):
        self.assertFalse(self.verify(self.signed(domain=b"OTHER-DOMAIN\x00"))[0])

    def test_wrong_transition_pin(self):
        self.assertFalse(self.verify(expected_transition_sha256="f"*64)[0])

    def test_wrong_roster_pin(self):
        self.assertEqual(self.verify(expected_roster_sha256="f"*64),
            (False,"ANCHOR_TRANSITION_ROSTER_DIVERGENCE"))

    def test_reserved_name(self):
        self.assertEqual(self.verify(reserved_names=("anchor-a",)),
            (False,"ANCHOR_TRANSITION_WITNESS_REUSE"))

    def test_reserved_key(self):
        self.assertEqual(self.verify(reserved_public_keys=(self.keys["anchor-b"],)),
            (False,"ANCHOR_TRANSITION_WITNESS_REUSE"))

    def test_invalid_reserved_key(self):
        self.assertEqual(self.verify(reserved_public_keys=(b"short",)),
            (False,"ANCHOR_TRANSITION_RESERVED_ROSTER_INVALID"))

    def test_duplicate_witness_keys(self):
        self.assertFalse(self.verify(witness_keys=dict.fromkeys(self.keys,self.keys["anchor-a"]))[0])

    def test_identity_conflict(self):
        self.assertFalse(self.verify(identity="b"*64)[0])

    def test_previous_pin_conflict(self):
        self.assertFalse(self.verify(previous_sha256="f"*64)[0])

    def test_current_pin_conflict(self):
        self.assertFalse(self.verify(current_sha256="f"*64)[0])

    def test_nonmonotonic_counts(self):
        for count in (0,1,2,True,258):
            with self.subTest(count=count):
                self.assertFalse(self.verify(current_count=count)[0])

    def test_signed_conflicting_history(self):
        changed=[{"generation":99}]+self.records[1:]
        self.args["current_sha256"]=_digest(changed)
        self.assertEqual(self.verify(snapshot=capture(changed)),
            (False,"HISTORICAL_SNAPSHOT_TRUSTED_PREFIX_DIVERGENCE"))

    def test_signed_wrong_snapshot(self):
        self.assertFalse(self.verify(snapshot=capture(self.records[:2]))[0])

    def test_signature_failure_precedes_continuity(self):
        env=self.signed()
        del env["signatures"]["anchor-a"]
        with patch.object(transition,"verify_continuity",side_effect=AssertionError("unexpected verification")) as verify:
            self.assertFalse(self.verify(env)[0])
            verify.assert_not_called()

    def test_execution_denied(self):
        self.assertFalse(transition.execution_permitted())
