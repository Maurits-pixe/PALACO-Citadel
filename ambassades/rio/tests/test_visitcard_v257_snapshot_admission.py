"""Independent snapshot anchors and rejection before deserialization."""
import hashlib
import unittest
from unittest.mock import patch
import visitcard_v256_snapshot_admission as admission
from visitcard_v254_historical_snapshot import capture, HistoricalSnapshot, materialize
from visitcard_v74_trusted_time import _digest

class SnapshotAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.records=[{"generation":0},{"generation":1}]
        self.snapshot=capture(self.records)
        self.pin=_digest(self.records)

    def verify(self,**changes):
        return admission.inspect(**dict(dict(snapshot=self.snapshot,
            expected_sha256=self.pin,expected_count=2),**changes))

    def early(self,reason,**changes):
        with patch.object(admission,"materialize",side_effect=AssertionError("parser reached")) as parse:
            self.assertEqual(self.verify(**changes),(False,reason))
            parse.assert_not_called()

    def test_authentic_snapshot(self):
        with patch.object(admission,"materialize",wraps=materialize) as parse:
            self.assertEqual(self.verify(),(True,"VERIFIED_EXTERNALLY_PINNED_HISTORICAL_SNAPSHOT_HOLD"))
            parse.assert_called_once_with(self.snapshot)

    def test_consistent_replacement(self):
        replacement=capture([{"generation":0},{"generation":99}])
        self.assertEqual(len(materialize(replacement)),2)
        self.early("HISTORICAL_SNAPSHOT_EXTERNAL_ANCHOR_DIVERGENCE",snapshot=replacement)

    def test_old_prefix_against_current_pin(self):
        self.early("HISTORICAL_SNAPSHOT_EXTERNAL_ANCHOR_DIVERGENCE",
            snapshot=capture(self.records[:1]),expected_count=1)

    def test_stale_pin_against_current_snapshot(self):
        self.early("HISTORICAL_SNAPSHOT_EXTERNAL_ANCHOR_DIVERGENCE",
            expected_sha256=_digest(self.records[:1]))

    def test_wrong_end_digest(self):
        self.early("HISTORICAL_SNAPSHOT_EXTERNAL_ANCHOR_DIVERGENCE",
            snapshot=self.snapshot._replace(digests=self.snapshot.digests[:-1]+("f"*64,)))

    def test_wrong_historical_digest(self):
        self.assertEqual(self.verify(snapshot=self.snapshot._replace(
            digests=("f"*64,)+self.snapshot.digests[1:])),
            (False,"INVALID_HISTORICAL_SNAPSHOT_ADMISSION"))

    def test_invalid_anchor(self):
        for bad in (None,True,b"a"*64,"a"*63,"A"*64,"g"*64,"a"*64+"\n"):
            with self.subTest(bad=bad):
                self.early("INVALID_HISTORICAL_SNAPSHOT_ADMISSION",expected_sha256=bad)

    def test_invalid_count(self):
        for bad in (-1,258,True,2.0,"2",None):
            with self.subTest(bad=bad):
                self.early("INVALID_HISTORICAL_SNAPSHOT_ADMISSION",expected_count=bad)

    def test_invalid_snapshot_types(self):
        for bad in (tuple(self.snapshot),None,self.snapshot._replace(
            canonical_bytes=bytearray(self.snapshot.canonical_bytes)),
            self.snapshot._replace(digests=list(self.snapshot.digests))):
            self.early("INVALID_HISTORICAL_SNAPSHOT_ADMISSION",snapshot=bad)

    def test_digest_shape(self):
        for bad in ((),self.snapshot.digests+("a"*64,),("G"*64,)+self.snapshot.digests[1:]):
            self.early("HISTORICAL_SNAPSHOT_DIGEST_SHAPE",snapshot=self.snapshot._replace(digests=bad))

    def test_byte_budget_precedes_hashing(self):
        with patch.object(admission,"MAX_BYTES",2),patch.object(admission.hashlib,
                "sha256",side_effect=AssertionError("hash reached")):
            self.early("HISTORICAL_SNAPSHOT_BYTE_BUDGET")

    def test_empty_bytes(self):
        self.early("HISTORICAL_SNAPSHOT_BYTE_BUDGET",
            snapshot=self.snapshot._replace(canonical_bytes=b""))

    def test_exact_byte_boundary(self):
        with patch.object(admission,"MAX_BYTES",len(self.snapshot.canonical_bytes)):
            self.assertTrue(self.verify()[0])

    def test_malformed_pinned_json(self):
        raw=b"[{"
        pin=hashlib.sha256(raw).hexdigest()
        self.assertEqual(self.verify(snapshot=HistoricalSnapshot(raw,("a"*64,pin)),
            expected_count=1,expected_sha256=pin),(False,"INVALID_HISTORICAL_SNAPSHOT_ADMISSION"))

    def test_noncanonical_pinned_json(self):
        raw=b" [ ]"
        pin=hashlib.sha256(raw).hexdigest()
        self.assertEqual(self.verify(snapshot=HistoricalSnapshot(raw,(pin,)),
            expected_count=0,expected_sha256=pin),(False,"INVALID_HISTORICAL_SNAPSHOT_ADMISSION"))

    def test_materialized_count_disagreement(self):
        with patch.object(admission,"materialize",return_value=[]):
            self.assertEqual(self.verify(),(False,"HISTORICAL_SNAPSHOT_COUNT_DIVERGENCE"))

    def test_empty_genesis(self):
        s=capture([])
        self.assertTrue(self.verify(snapshot=s,expected_count=0,expected_sha256=_digest([]))[0])

    def test_maximum_generations(self):
        records=[{"generation":i} for i in range(257)]
        self.assertTrue(self.verify(snapshot=capture(records),expected_count=257,
            expected_sha256=_digest(records))[0])

    def test_execution_denied(self):
        self.assertFalse(admission.execution_permitted())
