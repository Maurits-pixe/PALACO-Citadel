"""RIO v28.0 rotated custody history and anti-equivocation regressions.

Isolate this historical continuity boundary with a mocked v27.8 result.
Actual v27.8 cryptographic and SQLite integration tests remain separate.
"""
import base64
import copy
import sqlite3
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from visitcard_v173_state_transition import roster
from visitcard_v278_rotated_publication_custody import DOMAIN_A,DOMAIN_B,SCOPE as SOURCE_SCOPE
from visitcard_v280_rotated_custody_continuity import verify_in_transaction,inspect,execution_permitted
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical


def sign(payload,keys,domain):
    result={}
    for name,key in keys.items():
        result[name]=base64.urlsafe_b64encode(
            key.sign(domain+name.encode()+b"\x00"+_canonical(payload))
        ).rstrip(b"=").decode()
    return {"payload":payload,"signatures":result}


class V280RotatedCustodyContinuityTests(unittest.TestCase):
    def setUp(self):
        self.db=sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.execute("BEGIN")
        self.identity="a"*64
        self.private_a={name:Ed25519PrivateKey.generate() for name in ("a1","a2")}
        self.private_b={name:Ed25519PrivateKey.generate() for name in ("b1","b2")}
        def pub(keys):
            return {name:key.public_key().public_bytes(
                Encoding.Raw,PublicFormat.Raw) for name,key in keys.items()}
        self.keys_a=pub(self.private_a)
        self.keys_b=pub(self.private_b)
        self.roster_a=roster(self.keys_a)
        self.roster_b=roster(self.keys_b)
        self.history=[self.make_pair(1)]
        self.source={
            "transition_keys":{"t1":bytes([11])*32,"t2":bytes([12])*32},
            "expected_transition_roster_sha256":"a"*64,
            "publication_config":{},
            "observer_a":self.history[-1]["a"],
            "observer_b":self.history[-1]["b"],
            "expected_a_sha256":_digest(self.history[-1]["a"]),
            "expected_b_sha256":_digest(self.history[-1]["b"]),
            "keys_a":self.keys_a,
            "keys_b":self.keys_b,
            "expected_roster_a_sha256":self.roster_a,
            "expected_roster_b_sha256":self.roster_b,
            "reserved_names":(),
            "reserved_public_keys":(),
        }

    def make_pair(self,seq,*,alter=False):
        fields={
            "anchor_sha256":"1"*64,
            "history_sha256":"2"*64,
            "end_sha256":"3"*64,
            "succession_history_sha256":"4"*64,
            "transition_roster_sha256":"5"*64,
            "checkpoint_roster_sha256":"6"*64,
            "publication_history_sha256":str(seq%10)*64,
            "publication_end_sha256":"7"*64,
            "checkpoint_history_sha256":str(seq%10)*64,
            "checkpoint_end_sha256":"8"*64,
            "publication_roster_sha256":"9"*64,
        }
        def payload(observer,observer_roster):
            return dict(fields,version=1,scope=SOURCE_SCOPE,
                        registry_identity=self.identity,observer=observer,
                        count=seq,observer_roster_sha256=observer_roster,go13="HOLD")
        a=payload("A",self.roster_a)
        b=payload("B",self.roster_b)
        if alter:
            b["anchor_sha256"]="f"*64
        return {"a":sign(a,self.private_a,DOMAIN_A),
                "b":sign(b,self.private_b,DOMAIN_B)}

    def params(self,*,history=None,previous=None,source=None,
               minimum_sequence=1,**updates):
        h=self.history if history is None else history
        p=[] if previous is None else previous
        src=self.source if source is None else source
        args=dict(db=self.db,identity=self.identity,source_config=src,
            history=h,previous_history=p,
            expected_history_sha256=_digest(h),
            expected_previous_sha256=_digest(p),
            minimum_sequence=minimum_sequence,
            trusted_pair_sha256=_digest(h[minimum_sequence-1]),
            keys_a=self.keys_a,keys_b=self.keys_b,
            expected_roster_a_sha256=self.roster_a,
            expected_roster_b_sha256=self.roster_b,
            reserved_names=(),reserved_public_keys=())
        args.update(updates)
        return args

    def check(self,**kwargs):
        with patch("visitcard_v280_rotated_custody_continuity.verify_source",
                   return_value=(True,"VERIFIED_DUAL_ROTATED_PUBLICATION_CUSTODY_INFORMATIONAL_HOLD")):
            return verify_in_transaction(**self.params(**kwargs))

    def test_exact_dual_signed_custody(self):
        self.assertEqual(self.check(),(
            True,"VERIFIED_ROTATED_CUSTODY_CONTINUITY_INFORMATIONAL_HOLD"))

    def test_independent_historical_prefix(self):
        history=self.history+[self.make_pair(2)]
        source=dict(self.source,observer_a=history[-1]["a"],
                    observer_b=history[-1]["b"])
        self.assertTrue(self.check(history=history,previous=self.history,
            source=source,minimum_sequence=1)[0])

    def test_substituted_previous_history_denied(self):
        prior=[self.make_pair(1,alter=True)]
        history=self.history+[self.make_pair(2)]
        source=dict(self.source,observer_a=history[-1]["a"],observer_b=history[-1]["b"])
        self.assertEqual(self.check(history=history,previous=prior,source=source)[1],
                         "CUSTODY_CONTINUITY_FORK_OR_ROLLBACK")

    def test_observer_split_view_denied(self):
        self.assertFalse(self.check(history=[self.make_pair(1,alter=True)])[0])

    def test_wrong_history_pin_denied(self):
        self.assertEqual(self.check(expected_history_sha256="f"*64)[1],
                         "CUSTODY_CONTINUITY_FORK_OR_ROLLBACK")

    def test_wrong_historical_pin_denied(self):
        self.assertFalse(self.check(expected_previous_sha256="f"*64)[0])

    def test_forged_signature_denied(self):
        history=copy.deepcopy(self.history)
        history[0]["a"]["signatures"]["a1"]=history[0]["a"]["signatures"]["a2"]
        self.assertFalse(self.check(history=history)[0])

    def test_missing_signer_denied(self):
        history=copy.deepcopy(self.history)
        del history[0]["a"]["signatures"]["a2"]
        self.assertFalse(self.check(history=history)[0])

    def test_reused_observer_key_denied(self):
        keys_b=dict(self.keys_b)
        keys_b["b1"]=self.keys_a["a1"]
        self.assertEqual(self.check(keys_b=keys_b)[1],
                         "CUSTODY_CONTINUITY_ROSTER_INVALID")

    def test_untrusted_current_head_denied(self):
        source=dict(self.source,observer_a=self.history[0]["b"])
        self.assertEqual(self.check(source=source)[1],
                         "CUSTODY_CONTINUITY_SOURCE_HEAD_MISMATCH")

    def test_boolean_minimum_sequence_denied(self):
        self.assertFalse(self.check(minimum_sequence=True)[0])

    def test_stale_high_water_pin_denied(self):
        self.assertEqual(self.check(trusted_pair_sha256="f"*64)[1],
                         "CUSTODY_CONTINUITY_TRUSTED_PREFIX_DIVERGENCE")

    def test_upstream_v278_failure_propagates(self):
        with patch("visitcard_v280_rotated_custody_continuity.verify_source",
                   return_value=(False,"INVALID_ROTATED_CUSTODY")):
            self.assertEqual(verify_in_transaction(**self.params()),
                             (False,"INVALID_ROTATED_CUSTODY"))

    def test_outside_transaction_denied(self):
        self.db.rollback()
        self.assertEqual(verify_in_transaction(**self.params())[1],
                         "CUSTODY_CONTINUITY_RUNTIME_INVALID")

    def test_execution_never_permitted(self):
        self.assertFalse(execution_permitted())
