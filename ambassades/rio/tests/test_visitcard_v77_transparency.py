"""RIO v7.7 dual-custodian transparency history regression tests."""
import json
from datetime import timedelta
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from test_visitcard_v76_revocation_custody import V76RevocationCustodyTests, digest
from visitcard_v77_transparency import (
    DOMAIN, SCOPE, GENESIS, verify_transparency_consistency,
    execution_permitted,
)


class V77TransparencyTests(unittest.TestCase):
    def setUp(self):
        self.f = V76RevocationCustodyTests("test_empty_genesis_matches_empty_signed_snapshot")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.histories = self.build_histories()
        self.heads = self.get_heads(self.histories)
        self.pin = digest(self.histories)

    def params(self):
        return dict(
            v75_parameters=self.f.params(),
            revocation_events=self.f.events,
            revocation_authority_id=self.f.v.v.v.rev_id,
            revocation_authority_public_key=self.f.v.v.v.rev_pub,
            custody_receipts=self.f.receipts,
            independent_custodians=self.f.custodians,
            independently_pinned_sequence=self.f.sequence,
            independently_pinned_head_sha256=self.f.head,
            independently_pinned_custody_sha256=self.f.pin,
        )

    def sign(self, signer, payload):
        return self.f.v.v.v.sign(payload, self.f.private[signer], DOMAIN, signer)

    def build_histories(self, epochs=2):
        out = {}
        snapshot = self.f.v.v.v.snapshot
        for signer in self.f.custodians:
            prior = GENESIS
            events = []
            for epoch in range(1, epochs + 1):
                payload = {
                    "version":1,"scope":SCOPE,"signer_id":signer,
                    "epoch":epoch,"previous_checkpoint_sha256":prior,
                    "revocation_sequence":self.f.sequence,
                    "revocation_head_sha256":self.f.head,
                    "snapshot_sha256":digest(snapshot),
                    "observed_at":(self.f.v.snapshot_at +
                                   timedelta(seconds=35+epoch*5)).isoformat(),
                    "go13":"HOLD",
                }
                signed = self.sign(signer,payload)
                events.append(signed)
                prior = digest({
                    "version":1,"epoch":epoch,
                    "previous_checkpoint_sha256":prior,
                    "signed_evidence_sha256":digest(signed),
                    "go13":"HOLD",
                })
            out[signer] = events
        return out

    def get_heads(self, histories):
        heads = {}
        for signer, events in histories.items():
            previous = GENESIS
            for epoch, signed in enumerate(events, 1):
                previous = digest({
                    "version":1,"epoch":epoch,
                    "previous_checkpoint_sha256":previous,
                    "signed_evidence_sha256":digest(signed),
                    "go13":"HOLD",
                })
            heads[signer] = previous
        return heads

    def check(self, **kw):
        return verify_transparency_consistency(
            v76_parameters=kw.get("v76",self.params()),
            checkpoint_histories=kw.get("histories",self.histories),
            independently_pinned_epoch=kw.get("epoch",2),
            independently_pinned_terminal_heads=kw.get("heads",self.heads),
            independently_pinned_histories_sha256=kw.get("pin",self.pin),
        )

    def test_two_independent_consistent_histories(self):
        self.assertEqual(self.check(),(True,"VERIFIED_INFORMATIONAL_GO13_HOLD"))

    def test_truncated_first_custodian_blocks(self):
        histories = json.loads(json.dumps(self.histories))
        histories["custodian-one"].pop()
        self.assertFalse(self.check(histories=histories,
                                    pin=digest(histories))[0])

    def test_old_independent_epoch_pin_blocks(self):
        self.assertFalse(self.check(epoch=1)[0])

    def test_missing_custodian_history_blocks(self):
        histories = {"custodian-one":self.histories["custodian-one"]}
        self.assertFalse(self.check(histories=histories,
                                    pin=digest(histories))[0])

    def test_unpinned_history_reorder_blocks(self):
        histories = json.loads(json.dumps(self.histories))
        histories["custodian-one"].reverse()
        self.assertEqual(self.check(histories=histories)[1],
                         "HISTORIES_EXTERNAL_PIN_MISMATCH")

    def test_rewritten_history_even_with_new_pin_blocks_old_head(self):
        histories = json.loads(json.dumps(self.histories))
        payload = dict(histories["custodian-one"][1]["payload"])
        payload["observed_at"] = (
            self.f.v.snapshot_at + timedelta(seconds=70)).isoformat()
        histories["custodian-one"][1] = self.sign("custodian-one",payload)
        self.assertEqual(self.check(histories=histories,
                                    pin=digest(histories))[1],
                         "TERMINAL_CHECKPOINT_ROLLBACK_OR_SPLIT_VIEW")

    def test_forged_custodian_signature_blocks(self):
        histories = json.loads(json.dumps(self.histories))
        histories["custodian-one"][0]["signature"] = (
            histories["custodian-two"][0]["signature"])
        self.assertFalse(self.check(histories=histories,
                                    pin=digest(histories))[0])

    def test_wrong_predecessor_blocks(self):
        histories = json.loads(json.dumps(self.histories))
        payload = dict(histories["custodian-two"][1]["payload"])
        payload["previous_checkpoint_sha256"] = "0"*64
        histories["custodian-two"][1] = self.sign("custodian-two", payload)
        self.assertFalse(self.check(histories=histories,
                                    pin=digest(histories))[0])

    def test_split_view_other_head_blocks_even_with_new_signature(self):
        histories = json.loads(json.dumps(self.histories))
        payload = dict(histories["custodian-two"][1]["payload"])
        payload["revocation_head_sha256"] = "a"*64
        histories["custodian-two"][1] = self.sign("custodian-two", payload)
        self.assertFalse(self.check(histories=histories,
                                    pin=digest(histories),
                                    heads=self.get_heads(histories))[0])

    def test_stale_checkpoint_blocks(self):
        histories = json.loads(json.dumps(self.histories))
        payload = dict(histories["custodian-one"][0]["payload"])
        payload["observed_at"] = (
            self.f.v.snapshot_at - timedelta(seconds=1)).isoformat()
        histories["custodian-one"][0] = self.sign("custodian-one",payload)
        self.assertFalse(self.check(histories=histories,
                                    pin=digest(histories))[0])

    def test_duplicate_epoch_blocks(self):
        histories = json.loads(json.dumps(self.histories))
        payload = dict(histories["custodian-one"][1]["payload"])
        payload["epoch"] = 1
        histories["custodian-one"][1] = self.sign("custodian-one",payload)
        self.assertFalse(self.check(histories=histories,
                                    pin=digest(histories))[0])

    def test_boolean_epoch_pin_blocks(self):
        self.assertFalse(self.check(epoch=True)[0])

    def test_invalid_terminal_hash_pin_blocks(self):
        heads = dict(self.heads)
        heads["custodian-two"] = "not-a-hash"
        self.assertFalse(self.check(heads=heads)[0])

    def test_execution_never_permitted(self):
        self.assertFalse(execution_permitted())
