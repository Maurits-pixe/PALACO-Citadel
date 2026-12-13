"""Real v9.7–v10.2 verification; only v9.6 archive verdict isolated."""
import copy
import unittest
from unittest.mock import patch
import test_visitcard_v106_gossip_integration as gossip
from test_visitcard_v104_archive_integration import archive, replay

class PublicationIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.g=gossip.GossipIntegrationTests("test_authentic_gossip_and_receipts")
        self.g.setUp()
        self.addCleanup(self.g.doCleanups)
        self.f=self.g.fixture
        self.publication=self.f.f.f.f
        original=self.f.parameters
        self.conflicts=[]
        def parameters():
            result=original()
            upstream=self.f.f.v98()["v97_parameters"]
            target=result["v98_parameters"]["v97_parameters"]
            for field in ("independently_pinned_previous_publications",
                "independently_pinned_previous_sequence",
                "independently_pinned_previous_root_sha256",
                "independently_pinned_publication_history_sha256","trusted_now"):
                target[field]=upstream[field]
            target["witnessed_conflicting_views"]=self.conflicts
            source=upstream["v96_parameters"]
            custody=target["v96_parameters"]
            for field in ("historical_manifests","independently_pinned_checkpoint_sha256",
                          "independently_pinned_archive_sha256"):
                custody[field]=source[field]
            custody["v94_parameters"]={"v93_parameters":{
                "independent_archivists":source["v94_parameters"]["v93_parameters"]["independent_archivists"]}}
            return result
        self.f.parameters=parameters
        self.f.rebind()

    def verify(self):
        with patch("visitcard_v97_checkpoint_publication.verify_independent_tsa_archive",
                   return_value=(True,"ISOLATED_V96")):
            return replay.verify_archive_replay(succession=self.f.base.s,
                checkpoints=self.f.entries,previous_checkpoints=[],
                pinned_previous_sha256=archive._digest([]),
                pinned_history_sha256=archive._digest(self.f.entries))

    def test_authentic_publication_chain(self):
        result=self.verify()
        self.assertTrue(result[0],result)

    def test_signed_publication_split_view(self):
        from visitcard_v97_checkpoint_publication import GENESIS
        self.conflicts.append(self.publication.sign(1,GENESIS,altered=True))
        self.f.rebind()
        self.assertEqual(self.verify(),(False,
            "V100_V99_V98_V97_QUARANTINED_SIGNED_SPLIT_VIEW"))

    def test_forged_publication_conflict(self):
        from visitcard_v97_checkpoint_publication import GENESIS
        conflict=self.publication.sign(1,GENESIS,altered=True)
        name=next(iter(conflict["signatures"]))
        conflict["signatures"][name]=self.publication.events[0]["signatures"][name]
        self.conflicts.append(conflict)
        self.f.rebind()
        self.assertEqual(self.verify(),(False,
            "V100_V99_V98_V97_UNTRUSTED_OR_INVALID_ARCHIVE_PUBLICATION"))

    def test_identical_publication_retransmission(self):
        self.conflicts.append(copy.deepcopy(self.publication.events[0]))
        self.f.rebind()
        result=self.verify()
        self.assertTrue(result[0],result)

    def test_execution_denied(self):
        self.assertFalse(replay.execution_permitted())
