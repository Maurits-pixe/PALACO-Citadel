"""RIO v9.8 offline gossip and cross-checkpoint equivocation regressions."""
import base64
import copy
from datetime import timedelta
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding,PublicFormat
from test_visitcard_v97_checkpoint_publication import V97CheckpointPublicationTests
from visitcard_v74_trusted_time import _digest
from visitcard_v91_publication_log import merkle_root
from visitcard_v98_witness_gossip import (
    DOMAIN,GENESIS,SCOPE,verify_independent_witness_gossip,
    execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class V98WitnessGossipTests(unittest.TestCase):
    def setUp(self):
        self.f=V97CheckpointPublicationTests(
            "test_two_independent_published_checkpoint_witnesses")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.now=self.f.now
        self.private={
            "external-gossip-witness-a":Ed25519PrivateKey.generate(),
            "external-gossip-witness-b":Ed25519PrivateKey.generate(),
        }
        self.keys={name:key.public_key().public_bytes(
            Encoding.Raw,PublicFormat.Raw) for name,key in self.private.items()}
        self.published=self.f.events
        self.histories={name:self.sign_history(name,self.published)
                        for name in self.keys}
        self.previous={name:[] for name in self.keys}
        self.previous_pins={name:_digest([]) for name in self.keys}

    def sign_history(self,name,published,*,altered=False):
        result=[]
        prior=GENESIS
        for seq,event in enumerate(published,1):
            p={"version":1,"scope":SCOPE,"witness_id":name,
               "sequence":seq,"publication_sha256":_digest(event),
               "publication_root_sha256":merkle_root(published[:seq]),
               "previous_observation_sha256":prior,
               "observed_at":self.now.isoformat(),"go13":"HOLD"}
            if altered:
                p["publication_sha256"]="f"*64
            signed={"payload":p,"signature":encoded(
                self.private[name].sign(
                    DOMAIN+name.encode()+b"\x00"+_canonical(p)))}
            result.append(signed)
            prior=_digest(signed)
        return result

    def v97(self):
        f=self.f
        return dict(
            v96_parameters=f.v96(),
            independently_pinned_previous_publications=f.previous,
            publication_history=f.events,
            independently_pinned_previous_sequence=len(f.previous),
            independently_pinned_previous_root_sha256=merkle_root(f.previous),
            independently_pinned_publication_root_sha256=merkle_root(f.events),
            independently_pinned_publication_history_sha256=_digest(f.events),
            publication_witness_keys=f.keys,
            witnessed_conflicting_views=[],
            trusted_now=f.now,
        )

    def heads(self,histories):
        rows=[histories[name] for name in sorted(self.keys)]
        return _digest(rows),merkle_root(rows)

    def check(self,*,mock_v97=True,**kw):
        histories=kw.get("histories",self.histories)
        history_pin,root_pin=(self.heads(histories) if set(histories)==set(self.keys) else self.heads(self.histories))
        args=dict(
            v97_parameters=kw.get("v97",self.v97()),
            independent_gossip_witnesses=kw.get("keys",self.keys),
            witnessed_histories=histories,
            independently_pinned_previous_histories=kw.get(
                "previous",self.previous),
            independently_pinned_previous_heads=kw.get(
                "previous_pins",self.previous_pins),
            independently_pinned_gossip_history_sha256=kw.get(
                "history_pin",history_pin),
            independently_pinned_gossip_root_sha256=kw.get(
                "root_pin",root_pin),
            conflicting_observations=kw.get("conflicts",[]),
            trusted_now=kw.get("now",self.now),
        )
        if mock_v97:
            with patch("visitcard_v98_witness_gossip.verify_archive_checkpoint_publication",
                       return_value=(True,"MOCKED_V97")):
                return verify_independent_witness_gossip(**args)
        return verify_independent_witness_gossip(**args)

    def test_two_independent_witness_histories(self):
        self.assertEqual(self.check(),(
            True,"VERIFIED_INDEPENDENT_GOSSIP_INFORMATIONAL_GO13_HOLD"))

    def test_single_witness_signed_alternative_denied(self):
        bad=dict(self.histories)
        bad["external-gossip-witness-a"]=self.sign_history(
            "external-gossip-witness-a",self.published,altered=True)
        self.assertEqual(self.check(histories=bad)[1],
                         "QUARANTINED_CROSS_CHECKPOINT_EQUIVOCATION")

    def test_conflicting_gossip_evidence_quarantined(self):
        item=self.sign_history("external-gossip-witness-a",
                               self.published,altered=True)[0]
        self.assertEqual(self.check(conflicts=[item])[1],
                         "QUARANTINED_CROSS_CHECKPOINT_EQUIVOCATION")

    def test_identical_retransmission_accepted(self):
        self.assertTrue(self.check(conflicts=[
            copy.deepcopy(self.histories["external-gossip-witness-a"][0])])[0])

    def test_forged_conflicting_gossip_denied(self):
        item=self.sign_history("external-gossip-witness-a",
                               self.published,altered=True)[0]
        item["signature"]=self.histories[
            "external-gossip-witness-a"][0]["signature"]
        self.assertFalse(self.check(conflicts=[item])[0])

    def test_truncated_witness_history_denied(self):
        bad=dict(self.histories)
        bad["external-gossip-witness-b"]=[]
        self.assertEqual(self.check(histories=bad)[1],
                         "GOSSIP_HIGH_WATER_ANCHOR_INVALID")

    def test_missing_witness_denied(self):
        bad=dict(self.histories)
        bad.pop("external-gossip-witness-b")
        self.assertEqual(self.check(histories=bad)[1],
                         "GOSSIP_WITNESS_HISTORY_INCOMPLETE")

    def test_forged_signature_denied(self):
        bad=copy.deepcopy(self.histories)
        bad["external-gossip-witness-a"][0]["signature"]=bad[
            "external-gossip-witness-b"][0]["signature"]
        self.assertFalse(self.check(histories=bad)[0])

    def test_valid_existing_high_water_prefix(self):
        previous={name:[self.histories[name][0]] for name in self.keys}
        pins={name:_digest(previous[name]) for name in self.keys}
        self.assertTrue(self.check(previous=previous,previous_pins=pins)[0])

    def test_modified_previous_high_water_head_denied(self):
        pins=dict(self.previous_pins)
        pins["external-gossip-witness-a"]="f"*64
        self.assertEqual(self.check(previous_pins=pins)[1],
                         "GOSSIP_HIGH_WATER_ANCHOR_INVALID")

    def test_stale_history_pin_denied(self):
        self.assertEqual(self.check(history_pin="f"*64)[1],
                         "INDEPENDENT_GOSSIP_HEAD_MISMATCH")

    def test_stale_merkle_root_denied(self):
        self.assertEqual(self.check(root_pin="f"*64)[1],
                         "INDEPENDENT_GOSSIP_HEAD_MISMATCH")

    def test_reused_publication_witness_key_denied(self):
        keys=dict(self.keys)
        keys["external-gossip-witness-a"]=self.f.keys[
            "independent-archive-publication-a"]
        self.assertFalse(self.check(keys=keys)[0])

    def test_reused_gossip_witness_key_denied(self):
        keys=dict(self.keys)
        keys["external-gossip-witness-b"]=keys["external-gossip-witness-a"]
        self.assertFalse(self.check(keys=keys)[0])

    def test_future_gossip_observation_denied(self):
        bad=copy.deepcopy(self.histories)
        name="external-gossip-witness-a"
        p=dict(bad[name][0]["payload"])
        p["observed_at"]=(self.now+timedelta(minutes=1)).isoformat()
        bad[name][0]={"payload":p,"signature":encoded(
            self.private[name].sign(
                DOMAIN+name.encode()+b"\x00"+_canonical(p)))}
        self.assertFalse(self.check(histories=bad)[0])

    def test_unknown_conflict_witness_denied(self):
        p=dict(self.histories["external-gossip-witness-a"][0]["payload"])
        p["witness_id"]="not-registered"
        self.assertEqual(self.check(conflicts=[{"payload":p}])[1],
                         "UNKNOWN_GOSSIP_CONFLICT_WITNESS")

    def test_unknown_conflict_epoch_denied(self):
        name="external-gossip-witness-a"
        p=dict(self.histories[name][0]["payload"])
        p["sequence"]=2
        conflict={"payload":p,"signature":encoded(
            self.private[name].sign(
                DOMAIN+name.encode()+b"\x00"+_canonical(p)))}
        self.assertEqual(self.check(conflicts=[conflict])[1],
                         "UNKNOWN_GOSSIP_CONFLICT_EPOCH")

    def test_upstream_v97_failure_denied(self):
        self.assertFalse(self.check(mock_v97=False)[0])

    def test_boolean_high_water_sequence_denied(self):
        bad=copy.deepcopy(self.histories)
        name="external-gossip-witness-a"
        bad[name][0]["payload"]["sequence"]=True
        self.assertFalse(self.check(histories=bad)[0])

    def test_go13_cannot_be_overridden(self):
        self.assertFalse(execution_permitted())
