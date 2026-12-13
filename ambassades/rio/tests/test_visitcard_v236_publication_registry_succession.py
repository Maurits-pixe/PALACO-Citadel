"""Independent real Ed25519 succession regressions; no production key operations."""
import base64
import copy
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import visitcard_v235_publication_registry_succession as succession
import visitcard_v213_checkpoint_succession as other_domain
from visitcard_v173_state_transition import roster
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class PublicationRegistrySuccessionTests(unittest.TestCase):
    def setUp(self):
        self.identity="a"*64
        self.marker="b"*64
        self.initial=self.generate("initial")
        self.second=self.generate("second")
        self.third=self.generate("third")
        self.first=self.event(1,succession.GENESIS,self.initial,self.second)
        self.next=self.event(2,_digest(self.first),self.second,self.third)
        self.history=[self.first,self.next]
        self.previous=[self.first]

    def generate(self,prefix):
        return {prefix+"-"+n:Ed25519PrivateKey.generate() for n in ("a","b")}

    def public(self,private):
        return {n:k.public_key().public_bytes_raw() for n,k in private.items()}

    def envelope(self,payload,domain,private):
        return dict(payload=copy.deepcopy(payload),signatures={
            n:base64.urlsafe_b64encode(k.sign(domain+n.encode()+b"\x00"+
                _canonical(payload))).rstrip(b"=").decode() for n,k in private.items()})

    def event(self,generation,previous,old,new):
        p=succession.subject(identity=self.identity,marker_pin=self.marker,
            generation=generation,previous_pin=previous,
            old_keys=self.public(old),new_keys=self.public(new))
        return dict(outgoing=self.envelope(p,succession.OUT_DOMAIN,old),
            incoming=self.envelope(p,succession.IN_DOMAIN,new))

    def verify(self,**changes):
        args=dict(identity=self.identity,marker_pin=self.marker,
            initial_keys=self.public(self.initial),
            expected_initial_roster_sha256=roster(self.public(self.initial)),
            history=self.history,previous_history=self.previous,
            expected_history_sha256=_digest(self.history),
            expected_previous_history_sha256=_digest(self.previous),
            expected_current_roster_sha256=roster(self.public(self.third)),
            reserved_names=(),reserved_public_keys=())
        args.update(changes)
        return succession.verify_succession(**args)

    def test_authentic_two_generation_succession(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_PUBLICATION_REGISTRY_CHECKPOINT_WITNESS_SUCCESSION_HOLD"))

    def test_explicit_genesis(self):
        self.assertTrue(self.verify(history=[],previous_history=[],
            expected_history_sha256=_digest([]),expected_previous_history_sha256=_digest([]),
            expected_current_roster_sha256=roster(self.public(self.initial)))[0])

    def test_same_history_reverification(self):
        self.assertTrue(self.verify(previous_history=self.history,
            expected_previous_history_sha256=_digest(self.history))[0])

    def test_retired_keys_under_new_names(self):
        reused={"renamed-a":self.initial["initial-a"],"renamed-b":self.initial["initial-b"]}
        event=self.event(3,_digest(self.next),self.third,reused)
        history=self.history+[event]
        self.assertEqual(self.verify(history=history,expected_history_sha256=_digest(history),
            expected_current_roster_sha256=roster(self.public(reused))),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_RETIRED_WITNESS_REUSE"))

    def test_retired_names_with_fresh_keys(self):
        reused=self.generate("initial")
        event=self.event(3,_digest(self.next),self.third,reused)
        history=self.history+[event]
        self.assertEqual(self.verify(history=history,expected_history_sha256=_digest(history),
            expected_current_roster_sha256=roster(self.public(reused))),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_RETIRED_WITNESS_REUSE"))

    def test_signed_rollback(self):
        self.assertEqual(self.verify(history=[self.first],previous_history=self.history,
            expected_history_sha256=_digest([self.first]),
            expected_previous_history_sha256=_digest(self.history)),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_HISTORY_INVALID"))

    def test_signed_fork(self):
        alternative=self.generate("alternative")
        fork=[self.event(1,succession.GENESIS,self.initial,alternative)]
        self.assertEqual(self.verify(history=fork,expected_history_sha256=_digest(fork),
            expected_current_roster_sha256=roster(self.public(alternative))),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_PREFIX_DIVERGENCE"))

    def test_forged_outgoing_with_recomputed_pin(self):
        history=copy.deepcopy(self.history)
        s=history[1]["outgoing"]["signatures"]
        s["second-a"]=s["second-b"]
        self.assertFalse(self.verify(history=history,expected_history_sha256=_digest(history))[0])

    def test_forged_incoming_with_recomputed_pin(self):
        history=copy.deepcopy(self.history)
        s=history[1]["incoming"]["signatures"]
        s["third-a"]=s["third-b"]
        self.assertFalse(self.verify(history=history,expected_history_sha256=_digest(history))[0])

    def test_cross_domain_signature_rejected(self):
        history=copy.deepcopy(self.history)
        p=history[1]["incoming"]["payload"]
        history[1]["incoming"]=self.envelope(p,succession.OUT_DOMAIN,self.third)
        self.assertFalse(self.verify(history=history,expected_history_sha256=_digest(history))[0])

    def test_signed_wrong_generation(self):
        history=[self.first,self.event(3,_digest(self.first),self.second,self.third)]
        self.assertFalse(self.verify(history=history,expected_history_sha256=_digest(history))[0])

    def test_signed_wrong_predecessor(self):
        history=[self.first,self.event(2,"f"*64,self.second,self.third)]
        self.assertFalse(self.verify(history=history,expected_history_sha256=_digest(history))[0])

    def test_wrong_initial_roster_pin(self):
        self.assertEqual(self.verify(expected_initial_roster_sha256="0"*64),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_INITIAL_ROSTER_DIVERGENCE"))

    def test_wrong_current_roster_pin(self):
        self.assertEqual(self.verify(expected_current_roster_sha256="0"*64),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_CURRENT_ROSTER_DIVERGENCE"))

    def test_wrong_history_pin(self):
        self.assertEqual(self.verify(expected_history_sha256="0"*64),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_HISTORY_PIN_DIVERGENCE"))

    def test_wrong_previous_history_pin(self):
        self.assertEqual(self.verify(expected_previous_history_sha256="0"*64),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_HISTORY_PIN_DIVERGENCE"))

    def test_wrong_registry_identity(self):
        self.assertFalse(self.verify(identity="c"*64)[0])

    def test_wrong_marker(self):
        self.assertFalse(self.verify(marker_pin="c"*64)[0])

    def test_capacity_limit(self):
        self.assertEqual(self.verify(history=[self.first]*(succession.MAX_ROTATIONS+1)),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_HISTORY_INVALID"))

    def test_reserved_initial_key(self):
        self.assertEqual(self.verify(reserved_public_keys=[self.public(self.initial)["initial-a"]]),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))

    def test_reserved_historical_key(self):
        self.assertEqual(self.verify(reserved_public_keys=[self.public(self.second)["second-a"]]),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))

    def test_reserved_current_name(self):
        self.assertEqual(self.verify(reserved_names=["third-a"]),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_WITNESS_REUSE"))

    def test_invalid_reserved_key(self):
        self.assertEqual(self.verify(reserved_public_keys=[b"short"]),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_RESERVED_ROSTER_INVALID"))

    def test_invalid_reserved_name(self):
        self.assertEqual(self.verify(reserved_names=[1]),
            (False,"PUBLICATION_REGISTRY_CHECKPOINT_SUCCESSION_RESERVED_ROSTER_INVALID"))

    def test_non_genesis_first_predecessor(self):
        with self.assertRaises(ValueError):
            self.event(1,"f"*64,self.initial,self.second)

    def test_genesis_later_predecessor(self):
        with self.assertRaises(ValueError):
            self.event(2,succession.GENESIS,self.second,self.third)

    def test_previous_authority_domain_rejected(self):
        history=copy.deepcopy(self.history)
        p=history[1]["outgoing"]["payload"]
        history[1]["outgoing"]=self.envelope(p,other_domain.OUT_DOMAIN,self.second)
        self.assertFalse(self.verify(history=history,expected_history_sha256=_digest(history))[0])

    def test_missing_outgoing_signature(self):
        history=copy.deepcopy(self.history)
        del history[1]["outgoing"]["signatures"]["second-a"]
        self.assertFalse(self.verify(history=history,expected_history_sha256=_digest(history))[0])

    def test_missing_incoming_signature(self):
        history=copy.deepcopy(self.history)
        del history[1]["incoming"]["signatures"]["third-a"]
        self.assertFalse(self.verify(history=history,expected_history_sha256=_digest(history))[0])

    def test_execution_permanently_denied(self):
        self.assertFalse(succession.execution_permitted())
