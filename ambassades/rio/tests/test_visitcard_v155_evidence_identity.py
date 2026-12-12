import unittest
from unittest.mock import patch
import visitcard_v154_evidence_identity as identity
import test_visitcard_v152_source_admission as fixture

class EvidenceIdentityTests(unittest.TestCase):
    def fingerprint(self,value):
        return identity.evidence_identity(marker=value,runtime={},source={})

    def test_mapping_order_independent(self):
        self.assertEqual(self.fingerprint({"a":1,"b":2}),self.fingerprint({"b":2,"a":1}))

    def test_type_separation(self):
        values=[True,1,"1",b"1",None,False,0,[],{}]
        self.assertEqual(len({self.fingerprint(v) for v in values}),len(values))

    def test_list_order_bound(self):
        self.assertNotEqual(self.fingerprint([1,2]),self.fingerprint([2,1]))

    def test_length_framing(self):
        self.assertNotEqual(self.fingerprint([b"a",b"bc"]),self.fingerprint([b"ab",b"c"]))

    def test_domain_role_binding(self):
        self.assertNotEqual(identity.evidence_identity(marker={"x":1},runtime={},source={}),
                            identity.evidence_identity(marker={},runtime={"x":1},source={}))

    def test_nested_mutation(self):
        v={"keys":{"witness":b"a"*32}}
        before=self.fingerprint(v)
        v["keys"]["witness"]=b"b"*32
        self.assertNotEqual(before,self.fingerprint(v))

    def test_cycle_denied(self):
        v=[]
        v.append(v)
        with self.assertRaises(ValueError):
            self.fingerprint(v)

    def test_unsupported_values_denied(self):
        for v in (1.0,bytearray(b"a"),(1,),{1:"a"},2**64):
            with self.subTest(value=v),self.assertRaises(ValueError):
                self.fingerprint(v)

    def test_container_limit(self):
        with patch.object(identity,"MAX_CONTAINER",3):
            self.fingerprint([1,2,3])
            with self.assertRaises(ValueError):
                self.fingerprint([1,2,3,4])

    def test_node_limit(self):
        with patch.object(identity,"MAX_NODES",7):
            self.fingerprint(None)
            with self.assertRaises(ValueError):
                self.fingerprint([None])

    def test_byte_budget_boundary(self):
        # Four mappings/values and three string keys; frame overhead is 9 bytes.
        # Root mapping plus marker bytes and two empty maps = 7 framed values.
        size=7*9+3*8+len("markerruntimesource")+1
        with patch.object(identity,"MAX_BYTES",size):
            self.fingerprint(b"x")
        with patch.object(identity,"MAX_BYTES",size-1):
            with self.assertRaises(ValueError):
                self.fingerprint(b"x")

    def test_execution_denied(self):
        self.assertFalse(identity.execution_permitted())

class SignedReplacementTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SourceAdmissionTests("test_authentic_source_admission")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def test_valid_signed_release_replacement_rolls_back(self):
        def replay(**kwargs):
            self.f.r.config["release_sha256"]="e"*64
            self.f.r.config["expected_release_sha256"]="e"*64
            self.f.r.sign()
            self.f.sign()
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"CONSTITUTIONAL_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.f.unchanged()

    def test_valid_lower_version_floor_replacement_rolls_back(self):
        def replay(**kwargs):
            self.f.r.config["minimum_version"]=[14,1,0]
            return True,"TEST_REPLAY"
        self.assertEqual(self.f.verify(side_effect=replay),
            (False,"CONSTITUTIONAL_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.f.unchanged()
