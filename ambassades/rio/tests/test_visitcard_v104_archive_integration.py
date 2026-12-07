"""Real v10.0/v10.1/v10.2 signatures; v9.9 proof boundary isolated."""
import base64
import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import visitcard_v100_conflict_archive as archive
import visitcard_v101_archive_succession as succession
import visitcard_v102_archive_replay as replay
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def sign(key, message):
    return base64.urlsafe_b64encode(key.sign(message)).rstrip(b"=").decode()

def roster(keys):
    return {n:k.public_key().public_bytes_raw().hex() for n,k in keys.items()}

def role_sign(keys,payload,role):
    return {n:sign(k,succession.DOMAIN+role+b"\x00"+
                   succession._canonical([n,payload])) for n,k in keys.items()}

def checkpoint(keys,generation,previous,receipt_pin):
    r=roster(keys)
    payload={"version":1,"scope":archive.SCOPE,"go13":"HOLD",
             "previous_checkpoint_sha256":previous,
             "ledger_sha256":archive._digest([]),
             "evidence_sha256":archive._digest([]),
             "receipt_history_sha256":receipt_pin,
             "archive_roster_sha256":archive._digest(r),"count":0}
    args={"archive_keys":r,"previous_checkpoint_sha256":previous,
          "pinned_checkpoint_sha256":archive._digest(payload),
          "alternate_observations":[],
          "attestations":{n:sign(k,archive.DOMAIN+n.encode()+b"\x00"+
                                archive._canonical(payload)) for n,k in keys.items()},
          "v99_parameters":{"historical_conflict_ledger":[],
              "receipt_authorities":{},
              "independently_pinned_receipt_sha256":receipt_pin,
              "v98_parameters":{"independent_gossip_witnesses":{},
                  "witnessed_histories":{},
                  "v97_parameters":{"publication_witness_keys":{},
                      "v96_parameters":{"custodian_public_keys":{}}}}}}
    return {"generation":generation,"archive":args,"boundary_signatures":{}}

class ArchiveIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.old={n:Ed25519PrivateKey.generate() for n in ("a","b")}
        self.new={n:Ed25519PrivateKey.generate() for n in ("a","b")}
        old,new=roster(self.old),roster(self.new)
        p={"scope":succession.SCOPE,"version":1,"sequence":1,
           "previous_sha256":succession._digest({"scope":succession.SCOPE,"initial_roster":old}),
           "old_roster_sha256":succession._digest(old),"new_roster":new,"go13":"HOLD"}
        t={"payload":p,"outgoing":role_sign(self.old,p,b"OUTGOING"),
           "incoming":role_sign(self.new,p,b"INCOMING")}
        self.s=dict(initial_roster=old,pinned_initial_sha256=succession._digest(old),
                    history=[t],previous_history=[],pinned_previous_sha256=succession._digest([]),
                    pinned_history_sha256=succession._digest([t]),
                    pinned_active_roster_sha256=succession._digest(new))
        first=checkpoint(self.old,0,replay.GENESIS,"a"*64)
        self.previous=first["archive"]["pinned_checkpoint_sha256"]
        self.boundary={"scope":replay.SCOPE,"generation":1,
                       "previous_checkpoint_sha256":self.previous,
                       "transition_sha256":succession._digest(t),"go13":"HOLD"}
        self.entries=[first,self.branch("b"*64)]

    def branch(self,pin):
        entry=checkpoint(self.new,1,self.previous,pin)
        entry["boundary_signatures"]={
            "outgoing":role_sign(self.old,self.boundary,b"V102-OUTGOING"),
            "incoming":role_sign(self.new,self.boundary,b"V102-INCOMING")}
        return entry

    def verify(self,entries=None,previous=None):
        entries=self.entries if entries is None else entries
        previous=[] if previous is None else previous
        with patch.object(archive,"verify_gossip_receipt_registry",return_value=(True,"OK")):
            return replay.verify_archive_replay(succession=self.s,checkpoints=entries,
                previous_checkpoints=previous,pinned_previous_sha256=succession._digest(previous),
                pinned_history_sha256=succession._digest(entries))

    def test_real_archive_rotation(self):
        self.assertTrue(self.verify()[0])

    def test_missing_archive_attestation(self):
        del self.entries[1]["archive"]["attestations"]["a"]
        self.assertFalse(self.verify()[0])

    def test_retired_archive_attestation(self):
        old=checkpoint(self.old,1,self.previous,"b"*64)
        self.entries[1]["archive"]["attestations"]=old["archive"]["attestations"]
        self.assertFalse(self.verify()[0])

    def test_receipt_pin_tampering(self):
        self.entries[1]["archive"]["v99_parameters"]["independently_pinned_receipt_sha256"]="c"*64
        self.assertFalse(self.verify()[0])

    def test_signed_fork_against_pinned_history(self):
        alternative=[copy.deepcopy(self.entries[0]),self.branch("c"*64)]
        self.assertTrue(self.verify(alternative)[0])
        self.assertTrue(self.verify()[0])
        self.assertFalse(self.verify(alternative,copy.deepcopy(self.entries))[0])

    def test_archive_signature_replay(self):
        self.entries[1]["archive"]["attestations"]=self.entries[0]["archive"]["attestations"]
        self.assertFalse(self.verify()[0])

    def test_execution_denied(self):
        self.assertFalse(replay.execution_permitted())
