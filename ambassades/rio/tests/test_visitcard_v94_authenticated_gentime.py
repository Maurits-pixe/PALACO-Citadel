"""RIO v9.4 authenticated RFC3161 time and CMS signer tests.

Unit tests mock the v9.2/v9.3 decision gates to isolate v9.4 orchestration.
They are NOT real TSA token integration evidence.
"""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

from test_visitcard_v93_historical_tsa import V93HistoricalTSATests
from visitcard_v94_authenticated_gentime import (
    _time_from_verified_response, verify_authenticated_rfc3161_gentime,
    execution_permitted,
)


class V94AuthenticatedGenTimeTests(unittest.TestCase):
    def setUp(self):
        self.f=V93HistoricalTSATests("test_signed_crl_and_historical_cert_chain")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.args=self.f.params()
        self.time=self.f.gen

    def check(self,*,extraction=None,v92=(True,"PASS"),
              v93=(True,"PASS"),external=None,claimed=None):
        data=dict(self.args)
        if claimed is not None:
            data["claimed_gen_time"]=claimed
        result=(True,"BOUND",self.time) if extraction is None else extraction
        with (
            patch("visitcard_v94_authenticated_gentime.verify_rfc3161_offline",
                  return_value=v92) as first,
            patch("visitcard_v94_authenticated_gentime._extract_and_verify",
                  return_value=result) as extracted,
            patch("visitcard_v94_authenticated_gentime.verify_historical_tsa_certificates",
                  return_value=v93) as third,
        ):
            answer=verify_authenticated_rfc3161_gentime(
                v93_parameters=data,
                independently_pinned_extracted_gen_time=(
                    self.time.isoformat() if external is None else external),
                openssl_executable="/bin/false")
            calls=(first.call_count,extracted.call_count,third.call_count)
        return answer,calls

    def test_exact_verified_gentime_and_signer_binding(self):
        self.assertEqual(self.check()[0],(
            True,"VERIFIED_AUTHENTICATED_GENTIME_INFORMATIONAL_GO13_HOLD"))

    def test_v92_failure_blocks_extraction(self):
        result,calls=self.check(v92=(False,"INVALID_NONCE"))
        self.assertEqual(result[1],"V92_INVALID_NONCE")
        self.assertEqual(calls,(1,0,0))

    def test_cms_signer_mismatch_blocks_v93(self):
        result,calls=self.check(extraction=(
            False,"CMS_SIGNER_IDENTITY_MISMATCH",None))
        self.assertEqual(result[1],"CMS_SIGNER_IDENTITY_MISMATCH")
        self.assertEqual(calls,(1,1,0))

    def test_cms_signature_invalid_blocks_v93(self):
        result,calls=self.check(extraction=(
            False,"CMS_SIGNER_SIGNATURE_INVALID",None))
        self.assertFalse(result[0])
        self.assertEqual(calls[-1],0)

    def test_external_gentime_pin_mismatch(self):
        result,calls=self.check(external="2020-01-01T00:00:00+00:00")
        self.assertEqual(result[1],"EXTRACTED_GENTIME_EXTERNAL_PIN_MISMATCH")
        self.assertEqual(calls[-1],0)

    def test_historical_claim_mismatch(self):
        result,calls=self.check(
            claimed=self.time+timedelta(seconds=1))
        self.assertEqual(result[1],"RFC3161_GENTIME_HISTORICAL_CLAIM_MISMATCH")
        self.assertEqual(calls[-1],0)

    def test_naive_historical_claim_denied(self):
        result,_=self.check(claimed=self.time.replace(tzinfo=None))
        self.assertFalse(result[0])

    def test_invalid_v93_certificate_denied(self):
        result,calls=self.check(v93=(False,"HISTORICAL_CRL_INVALID"))
        self.assertEqual(result[1],"V93_HISTORICAL_CRL_INVALID")
        self.assertEqual(calls,(1,1,1))

    def test_no_signed_timestamp_line_denied(self):
        with self.assertRaises(ValueError):
            _time_from_verified_response(b"Status: Granted\n")

    def test_duplicate_signed_timestamp_lines_denied(self):
        with self.assertRaises(ValueError):
            _time_from_verified_response(
                b"Time stamp: Dec 5, 2026 10:11:12 GMT\n"*2)

    def test_time_stamp_plain_gmt_parsed(self):
        self.assertEqual(
            _time_from_verified_response(
                b"Time stamp: Dec 5, 2026 10:11:12 GMT\n"),
            datetime(2026,12,5,10,11,12,tzinfo=timezone.utc))

    def test_timestamp_fractional_seconds_parsed(self):
        self.assertEqual(
            _time_from_verified_response(
                b"Time stamp: Dec 5, 2026 10:11:12.123456 GMT\n"),
            datetime(2026,12,5,10,11,12,123456,tzinfo=timezone.utc))

    def test_malformed_timezone_denied(self):
        with self.assertRaises(ValueError):
            _time_from_verified_response(
                b"Time stamp: Dec 5, 2026 10:11:12 PST\n")

    def test_non_ascii_timestamp_denied(self):
        with self.assertRaises(UnicodeDecodeError):
            _time_from_verified_response(b"Time stamp: \xff\n")

    def test_boolean_timestamp_pin_denied(self):
        data=dict(self.args)
        answer=verify_authenticated_rfc3161_gentime(
            v93_parameters=data,independently_pinned_extracted_gen_time=True,
            openssl_executable="/bin/false")
        self.assertFalse(answer[0])

    def test_execution_never_permitted(self):
        self.assertFalse(execution_permitted())
