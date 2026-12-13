"""RIO v9.7 append-only archive publication and split-view regressions.

Isolate publication proofs with a mocked v9.6 verdict. Earlier v9.6
unit tests and real v9.5 RFC3161 OpenSSL integration remain separate.
"""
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

from test_visitcard_v96_tsa_archive import V96TsaArchiveTests
from visitcard_v74_trusted_time import _digest
from visitcard_v91_publication_log import merkle_root
from visitcard_v97_checkpoint_publication import (
    DOMAIN,GENESIS,SCOPE,verify_archive_checkpoint_publication,
    execution_permitted,
)
from visitcard_witness_enrollment import _canonical


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class V97CheckpointPublicationTests(unittest.TestCase):
    def setUp(self):
        self.f=V96TsaArchiveTests("test_exact_archive_with_two_custodians")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.now=self.f.now
        self.private={
            "independent-archive-publication-a":Ed25519PrivateKey.generate(),
            "independent-archive-publication-b":Ed25519PrivateKey.generate(),
        }
        self.keys={name:key.public_key().public_bytes(
            Encoding.Raw,PublicFormat.Raw) for name,key in self.private.items()}
        self.previous=[]
        self.events=[self.sign(1,GENESIS)]
        self.root=merkle_root(self.events)

    def v96(self):
        f=self.f
        return dict(
            v94_parameters=f.v94,
            archived_artifacts=f.artifacts,
            independently_pinned_previous_manifests=f.previous,
            historical_manifests=f.history,
            independently_pinned_previous_size=len(f.previous),
            independently_pinned_previous_root_sha256=merkle_root(f.previous),
            independently_pinned_archive_sha256=_digest(f.manifest),
            custodian_public_keys=f.keys,
            signed_archive_checkpoints=f.checkpoints,
            independently_pinned_checkpoint_sha256=f.pin,
            trusted_now=f.now,
        )

    def sign(self,sequence,previous,*,altered=False,
             timestamp=None,signer_ids=None):
        f=self.f
        data={
            "version":1,"scope":SCOPE,"sequence":sequence,
            "previous_publication_sha256":previous,
            "archive_root_sha256":merkle_root(f.history),
            "archive_size":len(f.history),
            "archive_checkpoint_sha256":f.pin,
            "archive_manifest_sha256":_digest(f.manifest),
            "observed_at":(self.now if timestamp is None else timestamp).isoformat(),
            "go13":"HOLD",
        }
        if altered:
            data["archive_root_sha256"]="f"*64
        names=self.private if signer_ids is None else signer_ids
        return {"payload":data,
                "signatures":{name:encoded(self.private[name].sign(
                    DOMAIN+name.encode()+b"\x00"+_canonical(data)))
                    for name in names}}

    def check(self,*,mock_v96=True,**kw):
        previous=kw.get("previous",self.previous)
        events=kw.get("events",self.events)
        args=dict(
            v96_parameters=kw.get("v96",self.v96()),
            independently_pinned_previous_publications=previous,
            publication_history=events,
            independently_pinned_previous_sequence=kw.get(
                "previous_sequence",len(previous)),
            independently_pinned_previous_root_sha256=kw.get(
                "previous_root",merkle_root(previous)),
            independently_pinned_publication_root_sha256=kw.get(
                "root",merkle_root(events)),
            independently_pinned_publication_history_sha256=kw.get(
                "history_pin",_digest(events)),
            publication_witness_keys=kw.get("keys",self.keys),
            witnessed_conflicting_views=kw.get("conflicts",[]),
            trusted_now=kw.get("now",self.now),
        )
        if mock_v96:
            with patch("visitcard_v97_checkpoint_publication.verify_independent_tsa_archive",
                       return_value=(True,"MOCKED_V96_ARCHIVE_ONLY")):
                return verify_archive_checkpoint_publication(**args)
        return verify_archive_checkpoint_publication(**args)

    def test_two_independent_published_checkpoint_witnesses(self):
        self.assertEqual(self.check(),(
            True,"VERIFIED_ARCHIVE_PUBLICATION_INFORMATIONAL_GO13_HOLD"))

    def test_append_only_second_epoch_and_high_water(self):
        second=self.sign(2,_digest(self.events[-1]),
                         timestamp=self.now+timedelta(seconds=5))
        events=self.events+[second]
        self.assertTrue(self.check(events=events,
            previous=self.events)[0])

    def test_split_view_from_one_signer_quarantined(self):
        conflict=self.sign(1,GENESIS,altered=True,
                           signer_ids=["independent-archive-publication-a"])
        self.assertEqual(self.check(conflicts=[conflict])[1],
                         "QUARANTINED_SIGNED_SPLIT_VIEW")

    def test_both_signers_same_alternative_quarantined(self):
        conflict=self.sign(1,GENESIS,altered=True)
        self.assertEqual(self.check(conflicts=[conflict])[1],
                         "QUARANTINED_SIGNED_SPLIT_VIEW")

    def test_identical_retransmission_not_split_view(self):
        self.assertTrue(self.check(conflicts=[
            {"payload":copy.deepcopy(self.events[0]["payload"]),
             "signatures":dict(self.events[0]["signatures"])}])[0])

    def test_forged_conflicting_view_denied(self):
        conflict=self.sign(1,GENESIS,altered=True)
        conflict["signatures"]["independent-archive-publication-a"]=(
            self.events[0]["signatures"]["independent-archive-publication-a"])
        self.assertFalse(self.check(conflicts=[conflict])[0])

    def test_replayed_witness_denied(self):
        events=copy.deepcopy(self.events)
        del events[0]["signatures"]["independent-archive-publication-b"]
        self.assertFalse(self.check(events=events)[0])

    def test_changed_archive_binding_denied(self):
        altered=self.sign(1,GENESIS,altered=True)
        self.assertEqual(self.check(events=[altered])[1],
                         "PUBLICATION_ARCHIVE_BINDING_INVALID")

    def test_rollback_of_pinned_previous_epoch_denied(self):
        self.assertFalse(self.check(previous=self.events,events=self.events)[0])

    def test_substituted_previous_history_denied(self):
        previous=[self.sign(1,GENESIS,altered=True)]
        second=self.sign(2,_digest(self.events[0]))
        self.assertEqual(self.check(previous=previous,
            events=self.events+[second])[1],
            "PUBLICATION_HISTORY_FORK_OR_ROLLBACK")

    def test_wrong_publication_root_pin_denied(self):
        self.assertEqual(self.check(root="f"*64)[1],
                         "INDEPENDENT_PUBLICATION_HEAD_MISMATCH")

    def test_wrong_complete_history_pin_denied(self):
        self.assertEqual(self.check(history_pin="f"*64)[1],
                         "INDEPENDENT_PUBLICATION_HEAD_MISMATCH")

    def test_boolean_high_water_sequence_denied(self):
        self.assertFalse(self.check(previous_sequence=True)[0])

    def test_witness_key_reuse_denied(self):
        keys=dict(self.keys)
        keys["independent-archive-publication-a"]=self.f.keys[
            "external-tsa-archivist-a"]
        self.assertFalse(self.check(keys=keys)[0])

    def test_duplicate_witness_keys_denied(self):
        keys=dict(self.keys)
        keys["independent-archive-publication-b"]=keys[
            "independent-archive-publication-a"]
        self.assertFalse(self.check(keys=keys)[0])

    def test_future_signed_publication_denied(self):
        event=self.sign(1,GENESIS,timestamp=self.now+timedelta(minutes=2))
        self.assertFalse(self.check(events=[event])[0])

    def test_older_second_publication_time_denied(self):
        second=self.sign(2,_digest(self.events[0]),
            timestamp=self.now-timedelta(seconds=10))
        self.assertEqual(self.check(events=self.events+[second])[1],
                         "PUBLICATION_TIME_ROLLBACK")

    def test_v96_failure_propagates_denial(self):
        self.assertFalse(self.check(mock_v96=False)[0])

    def test_malformed_conflict_evidence_denied(self):
        self.assertEqual(self.check(conflicts=[{}])[1],
                         "CONFLICT_EVIDENCE_MALFORMED")

    def test_future_conflict_signature_denied(self):
        conflict=self.sign(1,GENESIS,altered=True,
            timestamp=self.now+timedelta(minutes=2))
        self.assertFalse(self.check(conflicts=[conflict])[0])

    def test_execution_never_permitted(self):
        self.assertFalse(execution_permitted())
