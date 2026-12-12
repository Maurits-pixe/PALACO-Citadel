import base64
import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import visitcard_v114_snapshot_succession as s
import visitcard_v101_archive_succession as archive
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

def roster(keys):
    return {n:k.public_key().public_bytes_raw().hex() for n,k in keys.items()}

def sign(keys,payload,role,domain=s.DOMAIN):
    return {n:base64.urlsafe_b64encode(k.sign(domain+role+b"\x00"+
        _canonical([n,payload]))).rstrip(b"=").decode() for n,k in keys.items()}

class SnapshotSuccessionTests(unittest.TestCase):
    def setUp(self):
        self.old={n:Ed25519PrivateKey.generate() for n in ("a","b")}
        self.new={n:Ed25519PrivateKey.generate() for n in ("a","b")}
        self.initial=roster(self.old)
        self.genesis=_digest({"scope":s.SCOPE,"initial_roster":self.initial})
        self.event=self.transition(self.old,self.new,1,self.genesis)

    def transition(self,old,new,seq,previous,domain=s.DOMAIN):
        p={"scope":s.SCOPE,"version":1,"sequence":seq,
           "previous_sha256":previous,"old_roster_sha256":_digest(roster(old)),
           "new_roster":roster(new),"go13":"HOLD"}
        return {"payload":p,"outgoing":sign(old,p,b"OUTGOING",domain),
                "incoming":sign(new,p,b"INCOMING",domain)}

    def verify(self,history=None,previous=None,active=None,**changes):
        history=[self.event] if history is None else history
        previous=[] if previous is None else previous
        active=roster(self.new) if active is None else active
        args=dict(initial_roster=self.initial,pinned_initial_sha256=_digest(self.initial),
            history=history,previous_history=previous,pinned_previous_sha256=_digest(previous),
            pinned_history_sha256=_digest(history),pinned_active_roster_sha256=_digest(active))
        args.update(changes)
        return s.verify_snapshot_succession(**args)

    def test_valid_rotation(self):
        self.assertTrue(self.verify()[0])

    def test_rollback_denied(self):
        self.assertFalse(self.verify(history=[],previous=[self.event],active=self.initial)[0])

    def test_retired_key_reuse_denied(self):
        second=self.transition(self.new,self.old,2,_digest(self.event))
        self.assertFalse(self.verify(history=[self.event,second],active=self.initial)[0])

    def test_archive_domain_denied(self):
        bad=self.transition(self.old,self.new,1,self.genesis,archive.DOMAIN)
        self.assertFalse(self.verify(history=[bad])[0])

    def test_missing_outgoing_signature_denied(self):
        del self.event["outgoing"]["a"]
        self.assertFalse(self.verify()[0])

    def test_missing_incoming_signature_denied(self):
        del self.event["incoming"]["a"]
        self.assertFalse(self.verify()[0])

    def test_wrong_active_pin_denied(self):
        self.assertFalse(self.verify(pinned_active_roster_sha256="f"*64)[0])

    def test_wrong_initial_pin_denied(self):
        self.assertFalse(self.verify(pinned_initial_sha256="f"*64)[0])

    def test_noop_rotation_denied(self):
        bad=self.transition(self.old,self.old,1,self.genesis)
        self.assertFalse(self.verify(history=[bad],active=self.initial)[0])

    def test_retained_key_identity_rebinding_denied(self):
        new={"c":self.old["a"],"b":self.new["b"]}
        bad=self.transition(self.old,new,1,self.genesis)
        self.assertFalse(self.verify(history=[bad],active=roster(new))[0])

    def test_execution_denied(self):
        self.assertFalse(s.execution_permitted())
