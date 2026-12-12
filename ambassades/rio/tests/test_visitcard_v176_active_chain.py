import base64
import copy
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import test_visitcard_v166_evidence_checkpoint as fixture
import visitcard_v169_checkpoint_activation as activation
import visitcard_v171_external_activation_state as state
import visitcard_v173_state_transition as transition
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class ActiveChainTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.CheckpointTests("test_authentic_checkpoint")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.db=self.f.db
        self.identity=self.f.identity
        self.marker=self.f.f.r.f.config["pin"]
        self.previous=self.f.f.external_state_config["external_state"]
        self.state_private=self.f.f.state_private
        self.state_keys=self.f.f.state_keys
        self.activation_private,self.activation_keys=self.roster("activation")
        self.transition_private,self.transition_keys=self.roster("transition")
        self.cp={k:v for k,v in self.f.args.items() if k!="identity"}
        self.highwater="b"*64
        if self.highwater==self.previous["payload"]["highwater_sha256"]:
            self.highwater="c"*64
        self.sign_chain()

    def roster(self,prefix):
        private={prefix+"-"+n:Ed25519PrivateKey.generate() for n in ("a","b")}
        return private,{n:k.public_key().public_bytes_raw() for n,k in private.items()}

    def envelope(self,p,domain,private):
        return dict(payload=p,signatures={n:base64.urlsafe_b64encode(
            k.sign(domain+n.encode()+b"\x00"+_canonical(p))).rstrip(b"=").decode()
            for n,k in private.items()})

    def sign_chain(self):
        p=activation.subject(self.identity,2,self.marker,self.cp["witness_keys"])
        env=self.envelope(p,activation.DOMAIN,self.activation_private)
        self.ac=dict(activation=env,expected_activation_sha256=_digest(env),
            activation_keys=self.activation_keys)
        p=state.subject(identity=self.identity,marker_pin=self.marker,highwater_pin=self.highwater,
            count=2,state="ACTIVE",activation_pin=_digest(env),
            checkpoint_pin=self.cp["pinned_checkpoint_sha256"])
        self.current=self.envelope(p,state.DOMAIN,self.state_private)
        p=transition.subject(self.previous["payload"],self.current["payload"],
            _digest(self.previous),_digest(self.current),self.state_keys,self.transition_keys)
        self.proof=self.envelope(p,transition.DOMAIN,self.transition_private)

    def verify_state(self,**changes):
        args=dict(db=self.db,identity=self.identity,marker_pin=self.marker,
            highwater_pin=self.highwater,count=2,external_state=self.current,
            expected_state_sha256=_digest(self.current),state_keys=self.state_keys,
            activation_config=self.ac,checkpoint_config=self.cp)
        args.update(changes)
        self.db.execute("BEGIN IMMEDIATE")
        try:
            return state.verify_in_transaction(**args)
        finally:
            self.db.rollback()

    def verify_transition(self,**changes):
        args=dict(previous=self.previous,current=self.current,
            expected_previous_sha256=_digest(self.previous),
            expected_current_sha256=_digest(self.current),state_keys=self.state_keys,
            transition=self.proof,expected_transition_sha256=_digest(self.proof),
            transition_keys=self.transition_keys)
        args.update(changes)
        return transition.verify_transition(**args)

    def test_authentic_eight_witness_chain(self):
        keys=list(self.state_keys.values())+list(self.activation_keys.values())+list(self.cp["witness_keys"].values())+list(self.transition_keys.values())
        self.assertEqual(len(set(keys)),8)
        self.assertEqual(self.verify_state(),(True,"VERIFIED_EXTERNAL_ACTIVE_STATE_HOLD"))
        self.assertEqual(self.verify_transition(),(True,"VERIFIED_MONOTONIC_STATE_TRANSITION_HOLD"))

    def test_missing_activation(self):
        self.assertFalse(self.verify_state(activation_config=None)[0])

    def test_missing_checkpoint(self):
        self.assertFalse(self.verify_state(checkpoint_config=None)[0])

    def test_missing_transition(self):
        self.assertFalse(self.verify_transition(transition=None)[0])

    def test_external_state_pin_mismatch(self):
        self.assertFalse(self.verify_state(expected_state_sha256="0"*64)[0])

    def test_transition_pin_mismatch(self):
        self.assertFalse(self.verify_transition(expected_transition_sha256="0"*64)[0])

    def test_activation_signature_forgery(self):
        ac=copy.deepcopy(self.ac)
        ac["activation"]["signatures"]["activation-a"]=ac["activation"]["signatures"]["activation-b"]
        self.assertFalse(self.verify_state(activation_config=ac)[0])

    def test_removed_journal(self):
        self.db.execute("DROP TABLE main.rio_v163_evidence")
        self.db.commit()
        self.assertEqual(self.verify_state(),(False,"ACTIVATED_EVIDENCE_REGISTER_MISSING"))

    def test_reopened_journal(self):
        import sqlite3
        self.db.close()
        self.db=sqlite3.connect(self.f.path)
        self.f.db=self.db
        self.assertTrue(self.verify_state()[0])
        self.assertTrue(self.verify_transition()[0])

    def test_stale_bootstrap_denied(self):
        self.assertFalse(self.verify_state(external_state=self.previous,
            expected_state_sha256=_digest(self.previous),
            count=1,highwater_pin=self.previous["payload"]["highwater_sha256"],
            activation_config=None,checkpoint_config=None)[0])

    def test_state_activation_key_reuse(self):
        ac=dict(self.ac,activation_keys=self.state_keys)
        self.assertFalse(self.verify_state(activation_config=ac)[0])

    def test_state_transition_key_reuse(self):
        self.assertFalse(self.verify_transition(transition_keys=self.state_keys)[0])

    def test_checkpoint_history_mutation(self):
        cp=copy.deepcopy(self.cp)
        cp["history"][0]["global_sha256"]="0"*64
        self.assertFalse(self.verify_state(checkpoint_config=cp)[0])

    def test_execution_denied(self):
        self.assertFalse(state.execution_permitted())
        self.assertFalse(activation.execution_permitted())
        self.assertFalse(transition.execution_permitted())
