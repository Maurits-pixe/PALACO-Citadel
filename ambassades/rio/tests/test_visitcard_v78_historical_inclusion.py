"""RIO v7.8 full-replay inclusion and fork prevention regression tests."""
import json
from datetime import timedelta
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from test_visitcard_v77_transparency import V77TransparencyTests, digest
from visitcard_v78_historical_inclusion import (
    DOMAIN, SCOPE, GENESIS, CHECKPOINT_GENESIS,
    event_prefixes, verify_historical_inclusion, execution_permitted,
)


class V78HistoricalInclusionTests(unittest.TestCase):
    def setUp(self):
        self.f = V77TransparencyTests("test_two_independent_consistent_histories")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.epoch = 2
        self.checkpoints = self.build()
        self.heads = self.get_heads(self.checkpoints)
        self.proofs = []
        self.pin = self.bundle_pin(self.checkpoints, self.proofs)

    def prior(self):
        return dict(v76_parameters=self.f.params(),
            checkpoint_histories=self.f.histories,
            independently_pinned_epoch=2,
            independently_pinned_terminal_heads=self.f.heads,
            independently_pinned_histories_sha256=self.f.pin)

    def sign(self, signer, payload):
        return self.f.f.v.v.v.sign(payload, self.f.f.private[signer],
                                  DOMAIN, signer)

    def build(self):
        out = {}
        for signer in self.f.f.custodians:
            prior = CHECKPOINT_GENESIS
            entries = []
            for epoch in range(1, self.epoch + 1):
                payload = {
                    "version":1,"scope":SCOPE,"signer_id":signer,
                    "epoch":epoch,"event_count":0,
                    "event_prefix_sha256":GENESIS,
                    "previous_checkpoint_sha256":prior,
                    "observed_at":(self.f.f.v.snapshot_at +
                                   timedelta(seconds=40+epoch*5)).isoformat(),
                    "go13":"HOLD",
                }
                signed = self.sign(signer,payload)
                entries.append(signed)
                prior = digest({
                    "version":1,"epoch":epoch,
                    "previous_checkpoint_sha256":prior,
                    "signed_evidence_sha256":digest(signed),
                    "go13":"HOLD",
                })
            out[signer] = entries
        return out

    def get_heads(self, histories):
        heads = {}
        for signer, items in histories.items():
            prior = CHECKPOINT_GENESIS
            for epoch, signed in enumerate(items, 1):
                prior = digest({
                    "version":1,"epoch":epoch,
                    "previous_checkpoint_sha256":prior,
                    "signed_evidence_sha256":digest(signed),
                    "go13":"HOLD",
                })
            heads[signer] = prior
        return heads

    def bundle_pin(self, checkpoints, proofs):
        return digest({"historical_checkpoints":checkpoints,
                       "inclusion_proofs":proofs})

    def check(self, **kw):
        return verify_historical_inclusion(
            v77_parameters=self.prior(),
            historical_checkpoints=kw.get("checkpoints",self.checkpoints),
            inclusion_proofs=kw.get("proofs",self.proofs),
            independently_pinned_epoch=kw.get("epoch",self.epoch),
            independently_pinned_heads=kw.get("heads",self.heads),
            independently_pinned_bundle_sha256=kw.get("pin",self.pin))

    def test_valid_dual_history_empty_genesis(self):
        self.assertEqual(self.check(),(True,"VERIFIED_INFORMATIONAL_GO13_HOLD"))

    def test_replay_prefix_is_order_sensitive(self):
        events=[{"a":1},{"b":2}]
        self.assertEqual(event_prefixes([]),[GENESIS])
        self.assertEqual(len(event_prefixes(events)),3)
        self.assertNotEqual(event_prefixes(events)[-1],
                            event_prefixes(list(reversed(events)))[-1])

    def test_invalid_non_object_event_fails_closed(self):
        with self.assertRaises(ValueError):
            event_prefixes([1])

    def test_missing_custodian_blocks(self):
        cp={"custodian-one":self.checkpoints["custodian-one"]}
        self.assertFalse(self.check(checkpoints=cp,
                                    pin=self.bundle_pin(cp,[]))[0])

    def test_truncated_epoch_blocks(self):
        cp=json.loads(json.dumps(self.checkpoints))
        cp["custodian-one"].pop()
        self.assertFalse(self.check(checkpoints=cp,
                                    pin=self.bundle_pin(cp,[]))[0])

    def test_old_independent_epoch_pin_blocks(self):
        self.assertFalse(self.check(epoch=1)[0])

    def test_forged_signature_blocks(self):
        cp=json.loads(json.dumps(self.checkpoints))
        cp["custodian-one"][0]["signature"]=cp["custodian-two"][0]["signature"]
        self.assertFalse(self.check(checkpoints=cp,
                                    pin=self.bundle_pin(cp,[]))[0])

    def test_rewound_predecessor_blocks(self):
        cp=json.loads(json.dumps(self.checkpoints))
        p=dict(cp["custodian-one"][1]["payload"])
        p["previous_checkpoint_sha256"]="f"*64
        cp["custodian-one"][1]=self.sign("custodian-one",p)
        self.assertFalse(self.check(checkpoints=cp,
                                    pin=self.bundle_pin(cp,[]))[0])

    def test_split_view_prefix_blocks(self):
        cp=json.loads(json.dumps(self.checkpoints))
        p=dict(cp["custodian-two"][1]["payload"])
        p["event_prefix_sha256"]="f"*64
        cp["custodian-two"][1]=self.sign("custodian-two",p)
        self.assertFalse(self.check(checkpoints=cp,
                                    heads=self.get_heads(cp),
                                    pin=self.bundle_pin(cp,[]))[0])

    def test_invalid_event_count_blocks(self):
        cp=json.loads(json.dumps(self.checkpoints))
        p=dict(cp["custodian-one"][1]["payload"])
        p["event_count"]=1
        cp["custodian-one"][1]=self.sign("custodian-one",p)
        self.assertFalse(self.check(checkpoints=cp,
                                    pin=self.bundle_pin(cp,[]))[0])

    def test_boolean_epoch_blocks(self):
        self.assertFalse(self.check(epoch=True)[0])

    def test_old_bundle_pin_detects_edit(self):
        cp=json.loads(json.dumps(self.checkpoints))
        cp["custodian-one"].reverse()
        self.assertEqual(self.check(checkpoints=cp)[1],
                         "INDEPENDENT_HISTORICAL_BUNDLE_PIN_MISMATCH")

    def test_unpinned_terminal_head_blocks(self):
        heads=dict(self.heads)
        heads["custodian-one"]="a"*64
        self.assertEqual(self.check(heads=heads)[1],
                         "HISTORICAL_TERMINAL_HEAD_MISMATCH")

    def test_unclaimed_inclusion_proof_blocks(self):
        proofs=[{"event_index":1,"epoch":1,
                 "event_sha256":"a"*64,"prefix_sha256":GENESIS}]
        self.assertFalse(self.check(proofs=proofs,
                                    pin=self.bundle_pin(self.checkpoints,proofs))[0])

    def test_stale_final_history_blocks(self):
        cp=json.loads(json.dumps(self.checkpoints))
        p=dict(cp["custodian-one"][1]["payload"])
        p["observed_at"]=(self.f.f.v.snapshot_at-timedelta(hours=1)).isoformat()
        cp["custodian-one"][1]=self.sign("custodian-one",p)
        self.assertFalse(self.check(checkpoints=cp,
                                    pin=self.bundle_pin(cp,[]))[0])

    def test_execution_never_permitted(self):
        self.assertFalse(execution_permitted())
