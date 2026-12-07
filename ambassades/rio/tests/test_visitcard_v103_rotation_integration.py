import base64
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import visitcard_v101_archive_succession as succession
import visitcard_v102_archive_replay as replay
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class RotationIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.old = {n: Ed25519PrivateKey.generate() for n in ("a","b")}
        self.new = {n: Ed25519PrivateKey.generate() for n in ("a","b")}
        old, new = self.roster(self.old), self.roster(self.new)
        p = {"scope":succession.SCOPE,"version":1,"sequence":1,
             "previous_sha256":succession._digest({"scope":succession.SCOPE,"initial_roster":old}),
             "old_roster_sha256":succession._digest(old),"new_roster":new,"go13":"HOLD"}
        event = {"payload":p,"outgoing":self.sign(self.old,p,b"OUTGOING"),
                 "incoming":self.sign(self.new,p,b"INCOMING")}
        self.history = [event]
        self.s = dict(initial_roster=old,pinned_initial_sha256=succession._digest(old),
                      history=self.history,previous_history=[],
                      pinned_previous_sha256=succession._digest([]),
                      pinned_history_sha256=succession._digest(self.history),
                      pinned_active_roster_sha256=succession._digest(new))
        boundary = {"scope":replay.SCOPE,"generation":1,
                    "previous_checkpoint_sha256":"a"*64,
                    "transition_sha256":succession._digest(event),"go13":"HOLD"}
        self.entries = [
            self.entry(0,old,replay.GENESIS,"a"*64,{}),
            self.entry(1,new,"a"*64,"b"*64,
                       {"outgoing":self.sign(self.old,boundary,b"V102-OUTGOING"),
                        "incoming":self.sign(self.new,boundary,b"V102-INCOMING")})]
        self.boundary = boundary

    @staticmethod
    def roster(keys):
        return {n:k.public_key().public_bytes_raw().hex() for n,k in keys.items()}

    @staticmethod
    def sign(keys,payload,role):
        return {n:base64.urlsafe_b64encode(k.sign(succession.DOMAIN+role+b"\x00"+
                    succession._canonical([n,payload]))).rstrip(b"=").decode()
                for n,k in keys.items()}

    @staticmethod
    def entry(generation,roster,previous,head,signatures):
        return {"generation":generation,"boundary_signatures":signatures,
                "archive":{"archive_keys":roster,"previous_checkpoint_sha256":previous,
                           "pinned_checkpoint_sha256":head,"alternate_observations":[],
                           "v99_parameters":{"historical_conflict_ledger":[]}}}

    def verify(self, previous=None):
        previous=[] if previous is None else previous
        # The v10.0 archive proof is isolated; succession and boundary
        # signatures are verified by the actual production functions.
        with patch.object(replay,"verify_conflict_archive",return_value=(True,"OK")):
            return replay.verify_archive_replay(succession=self.s,
                checkpoints=self.entries,previous_checkpoints=previous,
                pinned_previous_sha256=succession._digest(previous),
                pinned_history_sha256=succession._digest(self.entries))[0]

    def test_real_rotation(self):
        self.assertTrue(self.verify())

    def test_retired_keys_cannot_sign_incoming(self):
        self.entries[1]["boundary_signatures"]["incoming"]=self.sign(
            self.old,self.boundary,b"V102-INCOMING")
        self.assertFalse(self.verify())

    def test_role_replay(self):
        self.entries[1]["boundary_signatures"]["incoming"]=self.sign(
            self.new,self.boundary,b"INCOMING")
        self.assertFalse(self.verify())

    def test_wrong_boundary_predecessor(self):
        self.boundary["previous_checkpoint_sha256"]="c"*64
        self.entries[1]["boundary_signatures"]["incoming"]=self.sign(
            self.new,self.boundary,b"V102-INCOMING")
        self.assertFalse(self.verify())

    def test_pinned_history_fork(self):
        import copy
        previous=copy.deepcopy(self.entries)
        previous[1]["archive"]["pinned_checkpoint_sha256"]="c"*64
        self.assertFalse(self.verify(previous))

    def test_tampered_succession(self):
        self.history[0]["outgoing"]["a"]=self.history[0]["incoming"]["a"]
        self.s["pinned_history_sha256"]=succession._digest(self.history)
        self.assertFalse(self.verify())

    def test_execution_denied(self):
        self.assertFalse(replay.execution_permitted())
