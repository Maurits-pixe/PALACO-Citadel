"""Verify v9.8 through v10.2 with real signatures; v9.7 is isolated."""
import copy
import unittest
from unittest.mock import patch
from test_visitcard_v105_receipt_integration import ReceiptIntegrationTests
from test_visitcard_v104_archive_integration import archive, replay
from visitcard_v91_publication_log import merkle_root

class GossipIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.fixture=ReceiptIntegrationTests("test_authentic_receipts_two_generations")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        # Reuse the portable receipt fixture; retain the publication evidence
        # required by the actual v9.8 verifier but not live v9.6 handles.
        original=self.fixture.parameters
        def parameters():
            result=original()
            upstream=self.fixture.f.v98()["v97_parameters"]
            target=result["v98_parameters"]["v97_parameters"]
            for field in ("publication_history","independently_pinned_publication_root_sha256"):
                target[field]=upstream[field]
            return result
        self.fixture.parameters=parameters
        self.fixture.rebind()

    def verify(self):
        f=self.fixture
        with patch("visitcard_v98_witness_gossip.verify_archive_checkpoint_publication",
                   return_value=(True,"ISOLATED_V97")):
            return replay.verify_archive_replay(succession=f.base.s,
                checkpoints=f.entries,previous_checkpoints=[],
                pinned_previous_sha256=archive._digest([]),
                pinned_history_sha256=archive._digest(f.entries))

    def test_authentic_gossip_and_receipts(self):
        result=self.verify()
        self.assertTrue(result[0],result)

    def resign_receipts_and_archive(self):
        f=self.fixture.f
        f.receipts=f.make_receipts()
        self.fixture.rebind()

    def test_forged_gossip_with_valid_receipts(self):
        f=self.fixture.f.f
        a,b=sorted(f.histories)
        f.histories[a][0]["signature"]=f.histories[b][0]["signature"]
        self.resign_receipts_and_archive()
        result=self.verify()
        self.assertFalse(result[0])
        self.assertEqual(result[1],"V100_V99_V98_UNTRUSTED_OR_INVALID_WITNESS_GOSSIP")

    def test_authentic_equivocation_with_valid_receipts(self):
        f=self.fixture.f.f
        a=sorted(f.histories)[0]
        f.histories[a]=f.sign_history(a,f.published,altered=True)
        self.resign_receipts_and_archive()
        self.assertEqual(self.verify(),(False,
            "V100_V99_V98_QUARANTINED_CROSS_CHECKPOINT_EQUIVOCATION"))

    def test_publication_root_mismatch(self):
        for entry in self.fixture.entries:
            entry["archive"]["v99_parameters"]["v98_parameters"]["v97_parameters"][
                "independently_pinned_publication_root_sha256"]="f"*64
        self.assertEqual(self.verify(),(False,"V100_V99_V98_GOSSIP_PUBLICATION_ROOT_MISMATCH"))

    def test_execution_denied(self):
        self.assertFalse(replay.execution_permitted())
