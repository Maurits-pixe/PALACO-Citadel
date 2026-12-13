"""Real v9.6–v10.2 verification; v9.4 timestamp verdict isolated."""
import copy
import unittest
from unittest.mock import patch
import test_visitcard_v107_publication_integration as publication
from test_visitcard_v104_archive_integration import archive, replay

class CustodyIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.p=publication.PublicationIntegrationTests("test_authentic_publication_chain")
        self.p.setUp()
        self.addCleanup(self.p.doCleanups)
        self.f=self.p.f
        original=self.f.parameters
        def parameters():
            result=original()
            source=self.f.f.v98()["v97_parameters"]["v96_parameters"]
            target=result["v98_parameters"]["v97_parameters"]["v96_parameters"]
            for field in ("archived_artifacts","independently_pinned_previous_manifests",
                          "independently_pinned_previous_size",
                          "independently_pinned_previous_root_sha256",
                          "signed_archive_checkpoints","trusted_now"):
                target[field]=source[field]
            v94=source["v94_parameters"]
            v93=v94["v93_parameters"]
            v92=v93["v92_parameters"]
            target["v94_parameters"]={
                "independently_pinned_extracted_gen_time":
                    v94["independently_pinned_extracted_gen_time"],
                "v93_parameters":{
                    **{k:v93[k] for k in ("independent_archivists",
                        "tsa_signer_certificate_pem","tsa_issuer_certificate_pem",
                        "historical_crl_pem")},
                    "v92_parameters":{k:v92[k] for k in (
                        "original_request_der","tsa_reply_der","exact_evidence_bytes",
                        "tsa_root_certificate_pem","tsa_intermediate_and_signer_pem",
                        "validated_crls_pem","independently_pinned_reply_sha256",
                        "independently_pinned_request_sha256")}}}
            return result
        self.f.parameters=parameters
        self.f.rebind()

    def verify(self, upstream=(True,"ISOLATED_V94")):
        with patch("visitcard_v96_tsa_archive.verify_authenticated_rfc3161_gentime",
                   return_value=upstream):
            return replay.verify_archive_replay(succession=self.f.base.s,
                checkpoints=self.f.entries,previous_checkpoints=[],
                pinned_previous_sha256=archive._digest([]),
                pinned_history_sha256=archive._digest(self.f.entries))

    def custody(self,entry):
        return entry["archive"]["v99_parameters"]["v98_parameters"]["v97_parameters"]["v96_parameters"]

    def test_authentic_custody_chain(self):
        result=self.verify()
        self.assertTrue(result[0],result)

    def test_modified_timestamp_bytes(self):
        self.custody(self.f.entries[0])["archived_artifacts"]["timestamp_response_der"]["$bytes"]+="00"
        self.assertEqual(self.verify(),(False,
            "V100_V99_V98_V97_V96_TSA_ARCHIVE_SOURCE_BYTES_DIVERGENCE"))

    def test_missing_custodian(self):
        self.custody(self.f.entries[0])["signed_archive_checkpoints"].pop()
        self.assertEqual(self.verify(),(False,
            "V100_V99_V98_V97_V96_INVALID_V96_CONFIGURATION"))

    def test_forged_custodian_attestation(self):
        from visitcard_v91_publication_log import merkle_root
        c=self.custody(self.f.entries[0])
        notes=c["signed_archive_checkpoints"]
        notes[0]["signature"]=notes[1]["signature"]
        c["independently_pinned_checkpoint_sha256"]=archive._digest({
            "attestations":notes,"root_sha256":merkle_root(c["historical_manifests"]),
            "go13":"HOLD"})
        self.assertEqual(self.verify(),(False,
            "V100_V99_V98_V97_V96_UNTRUSTED_OR_INVALID_TSA_ARCHIVE"))

    def test_timestamp_verdict_failure_propagates(self):
        self.assertEqual(self.verify((False,"TEST_TIMESTAMP_DENIAL")),(False,
            "V100_V99_V98_V97_V96_V94_TEST_TIMESTAMP_DENIAL"))

    def test_execution_denied(self):
        self.assertFalse(replay.execution_permitted())
