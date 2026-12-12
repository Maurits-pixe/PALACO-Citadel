"""Historical snapshot isolation and divergence regressions."""
import unittest
from unittest.mock import patch
import visitcard_v254_historical_snapshot as snapshot
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical

class HistoricalSnapshotTests(unittest.TestCase):
    def setUp(self):
        self.records=[{"generation":0,"nested":[{"value":"é"}]},
                      {"generation":1,"nested":[True,None]}]
        self.saved=snapshot.capture(self.records)

    def test_reference_equivalence(self):
        self.assertEqual(self.saved.canonical_bytes,_canonical(self.records))
        self.assertEqual(self.saved.digests,tuple(_digest(self.records[:i])
            for i in range(len(self.records)+1)))

    def test_empty_snapshot(self):
        s=snapshot.capture([])
        self.assertEqual(s.digests,(_digest([]),))
        self.assertEqual(snapshot.materialize(s),[])

    def test_original_nested_mutation(self):
        self.records[0]["nested"][0]["value"]="changed"
        self.assertEqual(snapshot.materialize(self.saved)[0]["nested"][0]["value"],"é")

    def test_original_append_and_clear(self):
        self.records.append({"generation":2})
        self.records.clear()
        self.assertEqual(len(snapshot.materialize(self.saved)),2)

    def test_materialized_copy_isolation(self):
        a=snapshot.materialize(self.saved)
        a[0]["nested"][0]["value"]="changed"
        a.clear()
        self.assertEqual(snapshot.materialize(self.saved),self.records)

    def test_immutable_fields(self):
        with self.assertRaises(AttributeError):
            self.saved.digests=()
        with self.assertRaises(TypeError):
            self.saved.digests[0]="f"*64

    def test_forged_historical_digest(self):
        forged=self.saved._replace(digests=("f"*64,)+self.saved.digests[1:])
        with self.assertRaises(ValueError):
            snapshot.materialize(forged)

    def test_forged_final_digest(self):
        forged=self.saved._replace(digests=self.saved.digests[:-1]+("f"*64,))
        with self.assertRaises(ValueError):
            snapshot.materialize(forged)

    def test_truncated_digest_sequence(self):
        with self.assertRaises(ValueError):
            snapshot.materialize(self.saved._replace(digests=self.saved.digests[:-1]))

    def test_noncanonical_bytes(self):
        with self.assertRaises(ValueError):
            snapshot.materialize(self.saved._replace(canonical_bytes=b" "+self.saved.canonical_bytes))

    def test_duplicate_json_keys(self):
        with self.assertRaises(ValueError):
            snapshot.materialize(self.saved._replace(canonical_bytes=b'[{"a":1,"a":2}]'))

    def test_changed_canonical_bytes(self):
        with self.assertRaises(ValueError):
            snapshot.materialize(self.saved._replace(canonical_bytes=b"[]"))

    def test_invalid_snapshot_type(self):
        with self.assertRaises(ValueError):
            snapshot.materialize(tuple(self.saved))

    def test_invalid_byte_type(self):
        with self.assertRaises(ValueError):
            snapshot.materialize(self.saved._replace(canonical_bytes=bytearray(self.saved.canonical_bytes)))

    def test_invalid_digest_container(self):
        with self.assertRaises(ValueError):
            snapshot.materialize(self.saved._replace(digests=list(self.saved.digests)))

    def test_mutation_after_first_digest(self):
        original=snapshot.prefix_digests
        def mutate(records):
            result=original(records)
            if records is self.records:
                records[0]["generation"]=99
            return result
        with patch.object(snapshot,"prefix_digests",side_effect=mutate):
            with self.assertRaisesRegex(ValueError,"snapshot divergence"):
                snapshot.capture(self.records)

    def test_mutation_after_detached_digest(self):
        original=snapshot.prefix_digests
        def mutate(records):
            result=original(records)
            if records is not self.records:
                self.records[0]["generation"]=99
            return result
        with patch.object(snapshot,"prefix_digests",side_effect=mutate):
            with self.assertRaisesRegex(ValueError,"snapshot divergence"):
                snapshot.capture(self.records)

    def test_independent_end_digest_disagreement(self):
        with patch.object(snapshot,"_digest",return_value="f"*64):
            with self.assertRaises(ValueError):
                snapshot.materialize(self.saved)

    def test_maximum_prefix_capacity(self):
        records=[{"generation":i} for i in range(257)]
        s=snapshot.capture(records)
        self.assertEqual(len(s.digests),258)
        self.assertEqual(snapshot.materialize(s),records)

    def test_overcapacity_capture(self):
        with self.assertRaises(ValueError):
            snapshot.capture([None]*258)

    def test_execution_denied(self):
        self.assertFalse(snapshot.execution_permitted())
