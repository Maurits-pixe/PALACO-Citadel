"""RIO v7.9 independent historical root and fork evidence regressions."""
import json
from datetime import timedelta
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_visitcard_v78_historical_inclusion import V78HistoricalInclusionTests, digest
from visitcard_v79_historical_roots import (
    ROOT_DOMAIN, ROOT_SCOPE, ROOT_GENESIS,
    verify_historical_roots_and_forks, execution_permitted,
)


class V79HistoricalRootsTests(unittest.TestCase):
    def setUp(self):
        self.f = V78HistoricalInclusionTests("test_valid_dual_history_empty_genesis")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.private = {
            "independent-root-a":Ed25519PrivateKey.generate(),
            "independent-root-b":Ed25519PrivateKey.generate(),
        }
        self.observers = {
            name:key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            for name,key in self.private.items()
        }
        self.attestations, self.head = self.make_history()
        self.forks = []
        self.pin = self.bundle_pin()

    def v78(self):
        return dict(
            v77_parameters=self.f.prior(),
            historical_checkpoints=self.f.checkpoints,
            inclusion_proofs=self.f.proofs,
            independently_pinned_epoch=self.f.epoch,
            independently_pinned_heads=self.f.heads,
            independently_pinned_bundle_sha256=self.f.pin,
        )

    def sign(self, name, payload):
        return self.f.f.f.v.v.sign(payload, self.private[name],
                                   ROOT_DOMAIN, name)

    def make_history(self):
        heads = self.f.checkpoints
        custodians = sorted(self.f.f.f.custodians)
        previous = ROOT_GENESIS
        notes = []
        for epoch in range(1, self.f.epoch+1):
            pair = [heads[name][epoch-1] for name in custodians]
            count = pair[0]["payload"]["event_count"]
            prefix = pair[0]["payload"]["event_prefix_sha256"]
            combined = digest({
                "version":1,"epoch":epoch,
                "custodians":[
                    {"signer_id":name,"checkpoint_sha256":digest(record)}
                    for name,record in zip(custodians,pair)],
                "go13":"HOLD",
            })
            for name in self.observers:
                payload = {
                    "version":1,"scope":ROOT_SCOPE,"signer_id":name,
                    "epoch":epoch,"previous_root_sha256":previous,
                    "custodian_checkpoint_sha256":combined,
                    "event_count":count,"event_prefix_sha256":prefix,
                    "observed_at":(
                        self.f.f.f.v.snapshot_at +
                        timedelta(seconds=60+epoch*5)).isoformat(),
                    "go13":"HOLD",
                }
                notes.append(self.sign(name,payload))
            previous = digest({
                "version":1,"epoch":epoch,
                "previous_root_sha256":previous,
                "custodian_checkpoint_sha256":combined,
                "event_count":count,"event_prefix_sha256":prefix,
                "go13":"HOLD",
            })
        return notes, previous

    def bundle_pin(self, notes=None, forks=None):
        return digest({"root_attestations":
                       self.attestations if notes is None else notes,
                       "equivocation_proofs":
                       self.forks if forks is None else forks})

    def check(self, **kw):
        return verify_historical_roots_and_forks(
            v78_parameters=self.v78(),
            independent_observers=kw.get("observers",self.observers),
            root_attestations=kw.get("attestations",self.attestations),
            equivocation_proofs=kw.get("forks",self.forks),
            independently_pinned_epoch=kw.get("epoch",self.f.epoch),
            independently_pinned_root_sha256=kw.get("head",self.head),
            independently_pinned_evidence_sha256=kw.get("pin",self.pin))

    def test_pinned_dual_roots_cover_all_epochs(self):
        self.assertEqual(self.check(), (True,"VERIFIED_INFORMATIONAL_GO13_HOLD"))

    def test_old_root_anchor_blocks(self):
        self.assertEqual(self.check(head="f"*64)[1],
                         "HISTORICAL_ROOT_ROLLBACK_OR_SPLIT_VIEW")

    def test_missing_root_attestation_blocks(self):
        notes=self.attestations[:-1]
        self.assertFalse(self.check(attestations=notes,
                                    pin=self.bundle_pin(notes=notes))[0])

    def test_duplicate_witness_blocks(self):
        notes=list(self.attestations)
        notes[1]=notes[0]
        self.assertFalse(self.check(attestations=notes,
                                    pin=self.bundle_pin(notes=notes))[0])

    def test_wrong_signature_blocks(self):
        notes=json.loads(json.dumps(self.attestations))
        notes[0]["signature"]=notes[1]["signature"]
        self.assertFalse(self.check(attestations=notes,
                                    pin=self.bundle_pin(notes=notes))[0])

    def test_reused_observer_root_blocks(self):
        keys=dict(self.observers)
        keys["independent-root-b"]=keys["independent-root-a"]
        self.assertFalse(self.check(observers=keys)[0])

    def test_custodian_root_reuse_blocks(self):
        keys=dict(self.observers)
        keys["independent-root-b"]=self.f.f.f.custodians["custodian-one"]
        self.assertFalse(self.check(observers=keys)[0])

    def test_reordered_attestations_block_external_pin(self):
        notes=list(reversed(self.attestations))
        self.assertEqual(self.check(attestations=notes)[1],
                         "INDEPENDENT_ROOT_EVIDENCE_PIN_MISMATCH")

    def test_wrong_predecessor_blocks(self):
        notes=json.loads(json.dumps(self.attestations))
        p=dict(notes[2]["payload"])
        p["previous_root_sha256"]="a"*64
        notes[2]=self.sign(p["signer_id"],p)
        self.assertFalse(self.check(attestations=notes,
                                    pin=self.bundle_pin(notes=notes))[0])

    def test_nonconsecutive_epoch_blocks(self):
        notes=json.loads(json.dumps(self.attestations))
        p=dict(notes[3]["payload"])
        p["epoch"]=3
        notes[3]=self.sign(p["signer_id"],p)
        self.assertFalse(self.check(attestations=notes,
                                    pin=self.bundle_pin(notes=notes))[0])

    def test_signed_conflicting_checkpoint_is_proven_and_blocked(self):
        original=self.f.checkpoints["custodian-one"][0]
        p=dict(original["payload"])
        p["event_prefix_sha256"]="f"*64
        alternative=self.f.sign("custodian-one",p)
        forks=[{"signer_id":"custodian-one","epoch":1,
                "conflicting_checkpoint":alternative}]
        self.assertEqual(self.check(forks=forks,
            pin=self.bundle_pin(forks=forks))[1],
            "CRYPTOGRAPHIC_EQUIVOCATION_PROVEN_HOLD")

    def test_forged_fork_exhibit_rejected_not_proven(self):
        original=self.f.checkpoints["custodian-one"][0]
        p=dict(original["payload"])
        p["event_prefix_sha256"]="f"*64
        alternative=self.f.sign("custodian-two",p)
        forks=[{"signer_id":"custodian-one","epoch":1,
                "conflicting_checkpoint":alternative}]
        self.assertNotEqual(self.check(forks=forks,
            pin=self.bundle_pin(forks=forks))[1],
            "CRYPTOGRAPHIC_EQUIVOCATION_PROVEN_HOLD")

    def test_identical_replay_is_not_fork_proof(self):
        forks=[{"signer_id":"custodian-one","epoch":1,
                "conflicting_checkpoint":
                    self.f.checkpoints["custodian-one"][0]}]
        self.assertEqual(self.check(forks=forks,
            pin=self.bundle_pin(forks=forks))[1],
            "FORK_EXHIBIT_NOT_A_VALID_CONFLICT")

    def test_false_boolean_epoch_pin_blocks(self):
        self.assertFalse(self.check(epoch=True)[0])

    def test_no_production_permissions(self):
        self.assertFalse(execution_permitted())
