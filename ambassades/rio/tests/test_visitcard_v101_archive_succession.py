import base64
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import visitcard_v101_archive_succession as m
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class SuccessionTests(unittest.TestCase):
    def setUp(self):
        self.old = {n:Ed25519PrivateKey.generate() for n in ("a","b")}
        self.new = {n:Ed25519PrivateKey.generate() for n in ("a","b")}
        self.initial = self.roster(self.old)
        self.active = self.roster(self.new)
        self.history = [self.event(self.old,self.new,1,
            m._digest({"scope":m.SCOPE,"initial_roster":self.initial}))]
    def roster(self,keys):
        return {n:k.public_key().public_bytes_raw().hex() for n,k in keys.items()}
    def event(self,old,new,seq,previous):
        p={"scope":m.SCOPE,"version":1,"sequence":seq,"previous_sha256":previous,
           "old_roster_sha256":m._digest(self.roster(old)),
           "new_roster":self.roster(new),"go13":"HOLD"}
        def signatures(keys,role):
            return {n:base64.urlsafe_b64encode(k.sign(m.DOMAIN+role+b"\x00"+m._canonical([n,p]))).rstrip(b"=").decode()
                    for n,k in keys.items()}
        return {"payload":p,"outgoing":signatures(old,b"OUTGOING"),
                "incoming":signatures(new,b"INCOMING")}
    def verify(self,previous=None,**overrides):
        previous=[] if previous is None else previous
        args=dict(initial_roster=self.initial,pinned_initial_sha256=m._digest(self.initial),
                  history=self.history,previous_history=previous,
                  pinned_previous_sha256=m._digest(previous),
                  pinned_history_sha256=m._digest(self.history),
                  pinned_active_roster_sha256=m._digest(self.active))
        args.update(overrides)
        return m.verify_archive_succession(**args)[0]
    def test_valid(self):
        self.assertTrue(self.verify())
    def test_retired_key(self):
        self.history.append(self.event(self.new,self.old,2,m._digest(self.history[-1])))
        self.active=self.initial
        self.assertFalse(self.verify())
    def test_missing_outgoing(self):
        del self.history[0]["outgoing"]["a"]
        self.assertFalse(self.verify())
    def test_wrong_role(self):
        self.history[0]["incoming"]=self.history[0]["outgoing"]
        self.assertFalse(self.verify())
    def test_tampering(self):
        self.history[0]["payload"]["go13"]="GO"
        self.assertFalse(self.verify())
    def test_rollback(self):
        previous=self.history[:]
        self.history=[]
        self.active=self.initial
        self.assertFalse(self.verify(previous))
    def test_bad_initial_pin(self):
        self.assertFalse(self.verify(pinned_initial_sha256="0"*64))
    def test_bad_active_pin(self):
        self.assertFalse(self.verify(pinned_active_roster_sha256="0"*64))
    def test_execution_denied(self):
        self.assertFalse(m.execution_permitted())
