import base64
import copy
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import visitcard_v173_state_transition as transition
import visitcard_v171_external_activation_state as state
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class StateTransitionTests(unittest.TestCase):
    def setUp(self):
        self.private={n:Ed25519PrivateKey.generate() for n in ("state-a","state-b")}
        self.transition_private={n:Ed25519PrivateKey.generate() for n in ("transition-a","transition-b")}
        self.keys={n:k.public_key().public_bytes_raw() for n,k in self.private.items()}
        self.transition_keys={n:k.public_key().public_bytes_raw() for n,k in self.transition_private.items()}
        self.previous=self.make_state("BOOTSTRAP",1,"a")
        self.current=self.make_state("ACTIVE",2,"b")
        self.sign_transition()

    def envelope(self,payload,domain,private):
        return dict(payload=payload,signatures={n:base64.urlsafe_b64encode(
            k.sign(domain+n.encode()+b"\x00"+_canonical(payload))).rstrip(b"=").decode()
            for n,k in private.items()})

    def make_state(self,status,count,highwater,activation="c",checkpoint="d",
                   identity="e",marker="f"):
        p=state.subject(identity=identity*64,marker_pin=marker*64,
            highwater_pin=highwater*64,count=count,state=status,
            activation_pin=activation*64 if status=="ACTIVE" else None,
            checkpoint_pin=checkpoint*64 if status=="ACTIVE" else None)
        return self.envelope(p,state.DOMAIN,self.private)

    def sign_transition(self):
        # Independent construction deliberately bypasses policy subject builder:
        # forbidden transitions still receive authentic signatures.
        p=self.previous["payload"]
        c=self.current["payload"]
        body=dict(version=1,scope=transition.SCOPE,registry_identity=c["registry_identity"],
            previous_state_sha256=_digest(self.previous),current_state_sha256=_digest(self.current),
            previous_count=p["consumed_count"],current_count=c["consumed_count"],
            state_roster_sha256=transition.roster(self.keys),
            transition_roster_sha256=transition.roster(self.transition_keys),go13="HOLD")
        self.proof=self.envelope(body,transition.DOMAIN,self.transition_private)

    def verify(self,**changes):
        args=dict(previous=self.previous,current=self.current,
            expected_previous_sha256=_digest(self.previous),
            expected_current_sha256=_digest(self.current),state_keys=self.keys,
            transition=self.proof,expected_transition_sha256=_digest(self.proof),
            transition_keys=self.transition_keys)
        args.update(changes)
        return transition.verify_transition(**args)

    def reject_signed(self):
        self.sign_transition()
        self.assertEqual(self.verify(),(False,"INVALID_OR_NONMONOTONIC_STATE_TRANSITION"))

    def test_authentic_bootstrap_to_active(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_MONOTONIC_STATE_TRANSITION_HOLD"))

    def test_authentic_active_to_active(self):
        self.previous=self.current
        self.current=self.make_state("ACTIVE",3,"9",checkpoint="8")
        self.sign_transition()
        self.assertTrue(self.verify()[0])

    def test_signed_downgrade(self):
        self.previous=self.current
        self.current=self.make_state("BOOTSTRAP",3,"9")
        self.reject_signed()

    def test_signed_bootstrap_repetition(self):
        self.current=self.make_state("BOOTSTRAP",2,"b")
        self.reject_signed()

    def test_signed_generation_skip(self):
        self.current=self.make_state("ACTIVE",3,"b")
        self.reject_signed()

    def test_signed_generation_rollback(self):
        self.current=self.make_state("ACTIVE",0,"b")
        self.reject_signed()

    def test_signed_equal_generation(self):
        self.current=self.make_state("ACTIVE",1,"b")
        self.reject_signed()

    def test_signed_highwater_reuse(self):
        self.current=self.make_state("ACTIVE",2,"a")
        self.reject_signed()

    def test_signed_registry_substitution(self):
        self.current=self.make_state("ACTIVE",2,"b",identity="9")
        self.reject_signed()

    def test_signed_marker_substitution(self):
        self.current=self.make_state("ACTIVE",2,"b",marker="9")
        self.reject_signed()

    def test_signed_activation_substitution(self):
        self.previous=self.current
        self.current=self.make_state("ACTIVE",3,"9",activation="8",checkpoint="7")
        self.reject_signed()

    def test_signed_checkpoint_reuse(self):
        self.previous=self.current
        self.current=self.make_state("ACTIVE",3,"9")
        self.reject_signed()

    def test_independent_predecessor_pin(self):
        self.assertFalse(self.verify(expected_previous_sha256="0"*64)[0])

    def test_independent_current_pin(self):
        self.assertFalse(self.verify(expected_current_sha256="0"*64)[0])

    def test_independent_transition_pin(self):
        self.assertFalse(self.verify(expected_transition_sha256="0"*64)[0])

    def test_transition_signature_forgery(self):
        proof=copy.deepcopy(self.proof)
        proof["signatures"]["transition-a"]=base64.urlsafe_b64encode(b"x"*64).rstrip(b"=").decode()
        self.assertFalse(self.verify(transition=proof,expected_transition_sha256=_digest(proof))[0])

    def test_state_signature_forgery(self):
        self.current["signatures"]["state-a"]=base64.urlsafe_b64encode(b"x"*64).rstrip(b"=").decode()
        self.reject_signed()

    def test_transition_roster_reuse(self):
        self.transition_private=self.private
        self.transition_keys=self.keys
        self.reject_signed()

    def test_cross_domain_key_reuse_under_different_names(self):
        self.transition_private["transition-a"]=self.private["state-a"]
        self.transition_keys["transition-a"]=self.keys["state-a"]
        self.reject_signed()

    def test_authentic_wrong_predecessor_binding(self):
        body=dict(self.proof["payload"],previous_state_sha256="0"*64)
        self.proof=self.envelope(body,transition.DOMAIN,self.transition_private)
        self.assertFalse(self.verify()[0])

    def test_execution_denied(self):
        self.assertFalse(transition.execution_permitted())
