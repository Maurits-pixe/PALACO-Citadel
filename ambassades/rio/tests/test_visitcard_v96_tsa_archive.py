"""RIO v9.6 TSA archive: byte-exact and history anti-fork regressions.

Mock v9.4 only to isolate the archive verification boundary. Real
cryptographic RFC3161 response and CRL tests are provided by v9.5.
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_visitcard_v93_historical_tsa import V93HistoricalTSATests
from visitcard_v74_trusted_time import _digest
from visitcard_v91_publication_log import merkle_root
from visitcard_v96_tsa_archive import (
    ARTIFACT_NAMES, DOMAIN, SCOPE, archive_manifest,
    verify_independent_tsa_archive, execution_permitted,
)
from visitcard_witness_enrollment import _canonical
import base64


def encoded(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


class V96TsaArchiveTests(unittest.TestCase):
    def setUp(self):
        self.f=V93HistoricalTSATests(
            "test_signed_crl_and_historical_cert_chain")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.v93=self.f.params()
        self.v92=self.v93["v92_parameters"]
        self.time=self.f.gen.isoformat()
        self.v94={
            "v93_parameters":self.v93,
            "independently_pinned_extracted_gen_time":self.time,
            "openssl_executable":"/bin/false",
        }
        self.artifacts={
            "original_request_der":self.v92["original_request_der"],
            "timestamp_response_der":self.v92["tsa_reply_der"],
            "exact_evidence_bytes":self.v92["exact_evidence_bytes"],
            "tsa_root_certificate_pem":self.v92["tsa_root_certificate_pem"],
            "tsa_signer_chain_pem":
                self.v92["tsa_intermediate_and_signer_pem"],
            "v92_validated_crls_pem":self.v92["validated_crls_pem"],
            "historical_signer_certificate_pem":
                self.v93["tsa_signer_certificate_pem"],
            "historical_issuer_certificate_pem":
                self.v93["tsa_issuer_certificate_pem"],
            "historical_crl_pem":self.v93["historical_crl_pem"],
        }
        self.manifest=archive_manifest(self.artifacts,verified_gen_time=self.time)
        self.previous=[]
        self.history=[self.manifest]
        self.private={
            "external-tsa-archivist-a":Ed25519PrivateKey.generate(),
            "external-tsa-archivist-b":Ed25519PrivateKey.generate(),
        }
        self.keys={name:key.public_key().public_bytes(
            Encoding.Raw,PublicFormat.Raw) for name,key in self.private.items()}
        self.now=self.f.now
        self.checkpoints=self.sign()
        self.pin=self.pin_of(self.checkpoints,self.history)

    def sign(self,history=None,previous=None,when=None):
        items=self.history if history is None else history
        old=self.previous if previous is None else previous
        at=(self.now if when is None else when).isoformat()
        notes=[]
        for name,key in self.private.items():
            p={"version":1,"scope":SCOPE,"custodian_id":name,
               "archive_size":len(items),
               "archive_root_sha256":merkle_root(items),
               "predecessor_size":len(old),
               "predecessor_root_sha256":merkle_root(old),
               "manifest_sha256":_digest(self.manifest),
               "timestamp_reply_sha256":self.v92[
                   "independently_pinned_reply_sha256"],
               "verified_gen_time":self.time,
               "observed_at":at,"go13":"HOLD"}
            notes.append({"payload":p,"signature":encoded(key.sign(
                DOMAIN+name.encode()+b"\x00"+_canonical(p)))})
        return notes

    def pin_of(self,notes,history):
        return _digest({"attestations":notes,
                        "root_sha256":merkle_root(history),"go13":"HOLD"})

    def check(self,*,mock_v94=True,**kw):
        previous=kw.get("previous",self.previous)
        history=kw.get("history",self.history)
        notes=kw.get("notes",self.checkpoints)
        params=dict(
            v94_parameters=kw.get("v94",self.v94),
            archived_artifacts=kw.get("artifacts",self.artifacts),
            independently_pinned_previous_manifests=previous,
            historical_manifests=history,
            independently_pinned_previous_size=kw.get("previous_size",len(previous)),
            independently_pinned_previous_root_sha256=kw.get(
                "previous_root",merkle_root(previous)),
            independently_pinned_archive_sha256=kw.get(
                "manifest_pin",_digest(self.manifest)),
            custodian_public_keys=kw.get("keys",self.keys),
            signed_archive_checkpoints=notes,
            independently_pinned_checkpoint_sha256=kw.get("pin",self.pin),
            trusted_now=kw.get("now",self.now),
        )
        if mock_v94:
            with patch("visitcard_v96_tsa_archive.verify_authenticated_rfc3161_gentime",
                       return_value=(True,"MOCKED_V94")):
                return verify_independent_tsa_archive(**params)
        return verify_independent_tsa_archive(**params)

    def test_exact_archive_with_two_custodians(self):
        self.assertEqual(self.check(),(
            True,"VERIFIED_TSA_ARCHIVE_INFORMATIONAL_GO13_HOLD"))

    def test_all_nine_artifacts_and_exact_lengths(self):
        self.assertEqual(len(self.manifest["artifacts"]),len(ARTIFACT_NAMES))
        self.assertEqual([x["name"] for x in self.manifest["artifacts"]],
                         list(ARTIFACT_NAMES))
        for record in self.manifest["artifacts"]:
            self.assertEqual(record["size"],len(self.artifacts[record["name"]]))

    def test_valid_existing_historical_prefix(self):
        earlier={"version":1,"scope":SCOPE,"sequence":0,"go13":"HOLD"}
        previous=[earlier]
        history=[earlier,self.manifest]
        notes=self.sign(history=history,previous=previous)
        self.assertTrue(self.check(previous=previous,history=history,
            notes=notes,pin=self.pin_of(notes,history))[0])

    def test_missing_original_response_bytes_denied(self):
        arts=dict(self.artifacts)
        arts.pop("timestamp_response_der")
        self.assertFalse(self.check(artifacts=arts)[0])

    def test_modified_timestamp_response_denied(self):
        arts=dict(self.artifacts)
        arts["timestamp_response_der"]+=b"tamper"
        self.assertEqual(self.check(artifacts=arts)[1],
                         "TSA_ARCHIVE_SOURCE_BYTES_DIVERGENCE")

    def test_modified_crl_bytes_denied(self):
        arts=dict(self.artifacts)
        arts["historical_crl_pem"]+=b"tamper"
        self.assertFalse(self.check(artifacts=arts)[0])

    def test_empty_artifact_denied(self):
        arts=dict(self.artifacts)
        arts["original_request_der"]=b""
        self.assertFalse(self.check(artifacts=arts)[0])

    def test_archive_manifest_pin_mismatch_denied(self):
        self.assertEqual(self.check(manifest_pin="f"*64)[1],
                         "ARCHIVE_MANIFEST_PIN_OR_HEAD_MISMATCH")

    def test_mutated_previous_prefix_denied(self):
        previous=[{"version":1,"scope":SCOPE,"different":True}]
        self.assertEqual(self.check(previous=previous)[1],
                         "TSA_ARCHIVE_HISTORY_ROLLBACK_OR_FORK")

    def test_wrong_predecessor_merkle_root_denied(self):
        self.assertEqual(self.check(previous_root="f"*64)[1],
                         "ARCHIVE_PREVIOUS_ANCHOR_INVALID")

    def test_truncated_archive_history_denied(self):
        self.assertFalse(self.check(history=[])[0])

    def test_missing_custodian_denied(self):
        notes=self.checkpoints[:1]
        self.assertFalse(self.check(notes=notes,
            pin=self.pin_of(notes,self.history))[0])

    def test_repeated_custodian_denied(self):
        notes=[self.checkpoints[0],self.checkpoints[0]]
        self.assertFalse(self.check(notes=notes,
            pin=self.pin_of(notes,self.history))[0])

    def test_forged_custodian_signature_denied(self):
        notes=[dict(x) for x in self.checkpoints]
        notes[0]["signature"]=notes[1]["signature"]
        self.assertFalse(self.check(notes=notes,
            pin=self.pin_of(notes,self.history))[0])

    def test_custodian_key_reused_from_v93_denied(self):
        keys=dict(self.keys)
        keys["external-tsa-archivist-a"]=self.f.keys[
            "external-crl-archivist-a"]
        self.assertEqual(self.check(keys=keys)[1],
                         "ARCHIVE_CUSTODIAN_KEY_REUSE")

    def test_independent_checkpoint_pin_mismatch_denied(self):
        self.assertEqual(self.check(pin="f"*64)[1],
                         "ARCHIVE_CHECKPOINT_INDEPENDENT_PIN_MISMATCH")

    def test_stale_checkpoint_denied(self):
        notes=self.sign(when=self.now-timedelta(minutes=10))
        self.assertFalse(self.check(notes=notes,
            pin=self.pin_of(notes,self.history))[0])

    def test_future_checkpoint_denied(self):
        notes=self.sign(when=self.now+timedelta(seconds=45))
        self.assertFalse(self.check(notes=notes,
            pin=self.pin_of(notes,self.history))[0])

    def test_boolean_previous_sequence_denied(self):
        self.assertFalse(self.check(previous_size=True)[0])

    def test_v94_failure_blocks_archive_success(self):
        self.assertFalse(self.check(mock_v94=False)[0])

    def test_execution_never_permitted(self):
        self.assertFalse(execution_permitted())
