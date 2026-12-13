"""Real RFC3161 through v10.2, with only v9.1 runtime gate isolated."""
import unittest
from unittest.mock import patch
import test_visitcard_v108_custody_integration as custody
import test_visitcard_v109_timestamp_integration as timestamp
from test_visitcard_v104_archive_integration import archive, replay
from visitcard_v96_tsa_archive import archive_manifest

class UnifiedReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        timestamp.TimestampIntegrationTests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        timestamp.TimestampIntegrationTests.tearDownClass()

    def setUp(self):
        t=timestamp.TimestampIntegrationTests("test_real_authenticated_timestamp_and_historical_custody")
        t.setUp()
        self.addCleanup(t.doCleanups)
        c=custody.CustodyIntegrationTests("test_authentic_custody_chain")
        c.setUp()
        self.addCleanup(c.doCleanups)
        self.f=c.f
        g=self.f.f.f
        p=g.f
        a=p.f
        a.v94=t.args
        a.v93=t.args["v93_parameters"]
        a.v92=a.v93["v92_parameters"]
        a.time=t.h.gen.isoformat()
        a.now=t.h.now
        a.artifacts={
            "original_request_der":a.v92["original_request_der"],
            "timestamp_response_der":a.v92["tsa_reply_der"],
            "exact_evidence_bytes":a.v92["exact_evidence_bytes"],
            "tsa_root_certificate_pem":a.v92["tsa_root_certificate_pem"],
            "tsa_signer_chain_pem":a.v92["tsa_intermediate_and_signer_pem"],
            "v92_validated_crls_pem":a.v92["validated_crls_pem"],
            "historical_signer_certificate_pem":a.v93["tsa_signer_certificate_pem"],
            "historical_issuer_certificate_pem":a.v93["tsa_issuer_certificate_pem"],
            "historical_crl_pem":a.v93["historical_crl_pem"]}
        a.manifest=archive_manifest(a.artifacts,verified_gen_time=a.time)
        a.history=[a.manifest]
        a.checkpoints=a.sign()
        a.pin=a.pin_of(a.checkpoints,a.history)
        from visitcard_v97_checkpoint_publication import GENESIS
        p.now=a.now
        p.events=[p.sign(1,GENESIS)]
        g.now=a.now
        g.published=p.events
        g.histories={n:g.sign_history(n,g.published) for n in g.keys}
        self.f.f.now=a.now
        self.f.f.receipts=self.f.f.make_receipts()
        original=self.f.parameters
        def parameters():
            result=original()
            result["v98_parameters"]["v97_parameters"]["v96_parameters"]["v94_parameters"]=t.args
            return result
        self.f.parameters=parameters
        self.f.rebind()

    def verify(self, gate=(True,"ISOLATED_V91")):
        with patch("visitcard_v92_rfc3161.verify_publication_log_checkpoint",return_value=gate):
            return replay.verify_archive_replay(succession=self.f.base.s,
                checkpoints=self.f.entries,previous_checkpoints=[],
                pinned_previous_sha256=archive._digest([]),
                pinned_history_sha256=archive._digest(self.f.entries))

    def test_unified_real_timestamp_replay(self):
        result=self.verify()
        self.assertTrue(result[0],result)

    def test_runtime_gate_denial_propagates(self):
        self.assertEqual(self.verify((False,"RUNTIME_DENIAL")),(False,
            "V100_V99_V98_V97_V96_V94_V92_V91_RUNTIME_DENIAL"))

    def test_wrong_timestamp_pin(self):
        a=self.f.entries[0]["archive"]["v99_parameters"]["v98_parameters"]["v97_parameters"]["v96_parameters"]
        a["v94_parameters"]["independently_pinned_extracted_gen_time"]="2000-01-01T00:00:00+00:00"
        self.assertFalse(self.verify()[0])

    def test_execution_denied(self):
        self.assertFalse(replay.execution_permitted())
