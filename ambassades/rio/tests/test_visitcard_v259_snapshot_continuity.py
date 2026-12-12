"""Historical snapshot continuity against separately retained test anchors."""
import unittest
from unittest.mock import patch
import visitcard_v258_snapshot_continuity as continuity
from visitcard_v254_historical_snapshot import capture
from visitcard_v74_trusted_time import _digest

class SnapshotContinuityTests(unittest.TestCase):
    def setUp(self):
        self.records=[{"generation":i,"value":str(i)} for i in range(3)]
        self.saved=capture(self.records)
        self.pin=_digest(self.records)
        self.prefix=_digest(self.records[:2])

    def verify(self,**changes):
        return continuity.inspect(**dict(dict(snapshot=self.saved,
            expected_sha256=self.pin,expected_count=3,minimum_count=2,
            trusted_prefix_sha256=self.prefix),**changes))

    def test_authentic_extension(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_HISTORICAL_SNAPSHOT_CONTINUITY_HOLD"))

    def test_exact_minimum(self):
        self.assertTrue(self.verify(minimum_count=3,trusted_prefix_sha256=self.pin)[0])

    def test_genesis_anchor(self):
        self.assertTrue(self.verify(minimum_count=0,trusted_prefix_sha256=_digest([]))[0])

    def test_empty_genesis(self):
        pin=_digest([])
        self.assertTrue(self.verify(snapshot=capture([]),expected_sha256=pin,
            expected_count=0,minimum_count=0,trusted_prefix_sha256=pin)[0])

    def test_rollback_before_snapshot_verification(self):
        old=self.records[:1]
        with patch.object(continuity,"verify_snapshot",side_effect=AssertionError("unexpected verification")) as verify:
            self.assertEqual(self.verify(snapshot=capture(old),expected_sha256=_digest(old),
                expected_count=1),(False,"HISTORICAL_SNAPSHOT_ROLLBACK"))
            verify.assert_not_called()

    def test_future_minimum(self):
        self.assertEqual(self.verify(minimum_count=4),(False,"HISTORICAL_SNAPSHOT_ROLLBACK"))

    def test_conflicting_newer_history(self):
        changed=[{"generation":0,"value":"conflict"}]+self.records[1:]+[{"generation":3}]
        self.assertEqual(self.verify(snapshot=capture(changed),expected_sha256=_digest(changed),
            expected_count=4),(False,"HISTORICAL_SNAPSHOT_TRUSTED_PREFIX_DIVERGENCE"))

    def test_conflicting_same_length_history(self):
        changed=[{"generation":0,"value":"conflict"}]+self.records[1:]
        self.assertEqual(self.verify(snapshot=capture(changed),expected_sha256=_digest(changed)),
            (False,"HISTORICAL_SNAPSHOT_TRUSTED_PREFIX_DIVERGENCE"))

    def test_wrong_trusted_prefix(self):
        self.assertEqual(self.verify(trusted_prefix_sha256="f"*64),
            (False,"HISTORICAL_SNAPSHOT_TRUSTED_PREFIX_DIVERGENCE"))

    def test_wrong_current_pin(self):
        self.assertEqual(self.verify(expected_sha256="f"*64),
            (False,"HISTORICAL_SNAPSHOT_EXTERNAL_ANCHOR_DIVERGENCE"))

    def test_forged_prefix_digest(self):
        forged=self.saved._replace(digests=self.saved.digests[:2]+("f"*64,)+self.saved.digests[3:])
        self.assertEqual(self.verify(snapshot=forged,trusted_prefix_sha256="f"*64),
            (False,"INVALID_HISTORICAL_SNAPSHOT_ADMISSION"))

    def test_invalid_counts(self):
        for bad in (-1,258,True,False,2.0,"2",None):
            for field in ("minimum_count","expected_count"):
                with self.subTest(field=field,bad=bad):
                    self.assertEqual(self.verify(**{field:bad}),
                        (False,"INVALID_HISTORICAL_SNAPSHOT_CONTINUITY"))

    def test_invalid_pins(self):
        for bad in (None,True,b"a"*64,"a"*63,"A"*64,"g"*64):
            for field in ("trusted_prefix_sha256","expected_sha256"):
                with self.subTest(field=field,bad=bad):
                    self.assertEqual(self.verify(**{field:bad}),
                        (False,"INVALID_HISTORICAL_SNAPSHOT_CONTINUITY"))

    def test_maximum_generations(self):
        records=[{"generation":i} for i in range(257)]
        self.assertTrue(self.verify(snapshot=capture(records),expected_count=257,
            expected_sha256=_digest(records),minimum_count=256,
            trusted_prefix_sha256=_digest(records[:256]))[0])

    def test_nested_verifier_failure_propagates(self):
        with patch.object(continuity,"verify_snapshot",return_value=(False,"TEST_DENIAL")):
            self.assertEqual(self.verify(),(False,"TEST_DENIAL"))

    def test_nested_verifier_exception_denied(self):
        with patch.object(continuity,"verify_snapshot",side_effect=ValueError("test")):
            self.assertEqual(self.verify(),(False,"INVALID_HISTORICAL_SNAPSHOT_CONTINUITY"))

    def test_old_anchors_do_not_establish_wall_clock_freshness(self):
        old=self.records[:1]
        pin=_digest(old)
        self.assertTrue(self.verify(snapshot=capture(old),expected_count=1,minimum_count=1,
            expected_sha256=pin,trusted_prefix_sha256=pin)[0])

    def test_execution_denied(self):
        self.assertFalse(continuity.execution_permitted())
