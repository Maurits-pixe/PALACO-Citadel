"""Differential checks against the existing canonical digest, never an admission gate."""
import random
import unittest
from unittest.mock import patch
import visitcard_v252_prefix_digest_candidate as candidate
from visitcard_v74_trusted_time import _digest
import test_visitcard_v238_rotated_publication_registry_checkpoint as fixture

class PrefixDigestEquivalenceTests(unittest.TestCase):
    def equivalent(self,records):
        actual=candidate.prefix_digests(records)
        self.assertIs(type(actual),tuple)
        self.assertEqual(actual,tuple(_digest(records[:i]) for i in range(len(records)+1)))

    def test_empty(self):
        self.equivalent([])

    def test_all_257_prefixes(self):
        self.equivalent([dict(generation=i,previous=str(i-1),nested=[i,True,None])
            for i in range(257)])

    def test_unicode_and_escaping(self):
        self.equivalent(["é","e\u0301","𐍈","日本語","\n\t\x00\"\\",{"雪":"🌍","a":"é"}])

    def test_key_order(self):
        a={"z":1,"a":{"y":2,"b":3}}
        b={"a":{"b":3,"y":2},"z":1}
        self.equivalent([a,b])
        self.assertEqual(candidate.prefix_digests([a]),candidate.prefix_digests([b]))

    def test_integer_and_boolean_types(self):
        self.equivalent([0,-1,2**4095,-(2**4095),True,False,None])

    def test_seeded_nested_cases(self):
        rng=random.Random(252)
        def tree(depth):
            if depth==0:
                return rng.choice([None,True,False,0,-12,"é","[]",123456])
            return rng.choice([tree(0),[tree(depth-1) for _ in range(3)],
                {str(i):tree(depth-1) for i in range(3)}])
        for _ in range(20):
            self.equivalent([tree(3) for _ in range(rng.randrange(20))])

    def test_authentic_registry_and_succession(self):
        f=fixture.RotatedPublicationRegistryCheckpointTests("test_authentic_three_generations")
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.equivalent(f.history)
        self.equivalent(f.args()["succession_config"]["history"])
        self.equivalent(f.args()["checkpoints"])

    def test_records_limit(self):
        with self.assertRaises(ValueError):
            candidate.prefix_digests([None]*258)

    def test_invalid_root(self):
        for value in (None,{},(),str("[]")):
            with self.subTest(value=value),self.assertRaises(ValueError):
                candidate.prefix_digests(value)

    def test_unsupported_values(self):
        for value in (1.0,float("nan"),float("inf"),b"x",(),{1:"a"},object(),2**4096):
            with self.subTest(value=repr(value)[:80]),self.assertRaises(ValueError):
                candidate.prefix_digests([value])

    def test_subclasses_rejected(self):
        class L(list): pass
        class D(dict): pass
        class S(str): pass
        class I(int): pass
        for value in (L(),D(),S("x"),I(1)):
            with self.assertRaises(ValueError):
                candidate.prefix_digests([value])

    def test_cycle_rejected(self):
        cycle=[]
        cycle.append(cycle)
        with self.assertRaises(ValueError):
            candidate.prefix_digests([cycle])

    def test_depth_budget(self):
        value=None
        for _ in range(33):
            value=[value]
        with self.assertRaises(ValueError):
            candidate.prefix_digests([value])

    def test_container_budget(self):
        with self.assertRaises(ValueError):
            candidate.prefix_digests([[None]*8193])

    def test_node_budget(self):
        with patch.object(candidate,"MAX_NODES",4),self.assertRaises(ValueError):
            candidate.prefix_digests([[1,2,3,4]])

    def test_raw_byte_budget(self):
        with patch.object(candidate,"MAX_BYTES",8),self.assertRaises(ValueError):
            candidate.prefix_digests(["123456789"])

    def test_canonical_escape_byte_budget(self):
        with patch.object(candidate,"MAX_BYTES",8),self.assertRaises(ValueError):
            candidate.prefix_digests(["\x00\x00"])

    def test_no_cross_call_cache(self):
        records=[{"a":1}]
        before=candidate.prefix_digests(records)
        records[0]["a"]=2
        self.equivalent(records)
        self.assertNotEqual(before,candidate.prefix_digests(records))

    def test_one_serialization_per_record(self):
        records=[{"generation":i} for i in range(257)]
        with patch.object(candidate,"_canonical",wraps=candidate._canonical) as canonical:
            self.equivalent(records)
            self.assertEqual(canonical.call_count,257)

    def test_execution_denied(self):
        self.assertFalse(candidate.execution_permitted())
