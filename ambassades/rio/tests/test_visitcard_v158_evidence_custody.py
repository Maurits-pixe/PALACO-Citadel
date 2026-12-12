import unittest
from unittest.mock import patch
import visitcard_v156_evidence_custody as custody
import visitcard_v154_evidence_identity as identity
import visitcard_v151_source_admission as admission
import test_visitcard_v152_source_admission as fixture

class SnapshotTests(unittest.TestCase):
    def setUp(self):
        shared={"values":[b"a",1,True,None]}
        self.original=dict(marker=shared,runtime={"shared":shared},source={})

    def test_roundtrip_fingerprint(self):
        frozen,pin=custody.capture(**self.original)
        self.assertEqual(custody.materialize(frozen),self.original)
        self.assertEqual(identity.evidence_identity(**custody.materialize(frozen)),pin)

    def test_external_nested_mutation_isolated(self):
        frozen,pin=custody.capture(**self.original)
        self.original["marker"]["values"].append(b"changed")
        self.assertEqual(identity.evidence_identity(**custody.materialize(frozen)),pin)
        self.assertNotEqual(identity.evidence_identity(**self.original),pin)

    def test_working_copies_independent(self):
        frozen,pin=custody.capture(**self.original)
        first=custody.materialize(frozen)
        second=custody.materialize(frozen)
        first["marker"]["values"].clear()
        self.assertEqual(identity.evidence_identity(**second),pin)
        self.assertEqual(identity.evidence_identity(**custody.materialize(frozen)),pin)

    def test_shared_aliases_detached(self):
        frozen,_=custody.capture(**self.original)
        working=custody.materialize(frozen)
        self.assertIsNot(working["marker"],working["runtime"]["shared"])
        working["marker"]["values"].append(5)
        self.assertEqual(len(working["runtime"]["shared"]["values"]),4)

    def test_immutable_representation(self):
        frozen,_=custody.capture(**self.original)
        def inspect(node):
            self.assertIs(type(node),tuple)
            tag,value=node
            if tag=="dict":
                for k,v in value:
                    inspect(k)
                    inspect(v)
            elif tag=="list":
                for item in value:
                    inspect(item)
            else:
                self.assertEqual(tag,"atom")
                self.assertIn(type(value),(str,bytes,int,bool,type(None)))
        inspect(frozen)

    def test_capture_divergence(self):
        real=custody.materialize
        def changed(frozen):
            self.original["marker"]["values"].append(b"changed")
            return real(frozen)
        with patch.object(custody,"materialize",side_effect=changed):
            with self.assertRaisesRegex(ValueError,"capture divergence"):
                custody.capture(**self.original)

    def test_cycle_rejected(self):
        value=[]
        value.append(value)
        with self.assertRaises(ValueError):
            custody.capture(marker=value,runtime={},source={})

    def test_mutable_bytearray_rejected(self):
        with self.assertRaises(ValueError):
            custody.capture(marker=bytearray(b"a"),runtime={},source={})

    def test_capture_container_budget(self):
        with patch.object(custody,"MAX_CONTAINER",3):
            with self.assertRaises(ValueError):
                custody.capture(**self.original)

    def test_capture_node_budget(self):
        with patch.object(custody,"MAX_NODES",2):
            with self.assertRaises(ValueError):
                custody.capture(**self.original)

    def test_capture_depth_budget(self):
        with patch.object(custody,"MAX_DEPTH",1):
            with self.assertRaises(ValueError):
                custody.capture(**self.original)

    def test_capture_byte_budget(self):
        # Root, three keys, three values; seven 9-byte frames.
        limit=7*9+len("markerruntimesource")+1
        with patch.object(custody,"MAX_BYTES",limit):
            custody.capture(marker=b"x",runtime={},source={})
        with patch.object(custody,"MAX_BYTES",limit-1):
            with self.assertRaises(ValueError):
                custody.capture(marker=b"x",runtime={},source={})

    def test_execution_denied(self):
        self.assertFalse(custody.execution_permitted())

class AtomicCustodyTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SourceAdmissionTests("test_authentic_source_admission")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)

    def test_detached_runtime_used(self):
        real=admission._runtime_ok
        seen=[]
        def checked(registry,marker,config):
            seen.append(config)
            self.assertIsNot(config,self.f.r.config)
            self.assertIsNot(config["files"],self.f.r.config["files"])
            return real(registry,marker,config)
        with patch.object(admission,"_runtime_ok",side_effect=checked):
            self.assertTrue(self.f.verify()[0])
        self.assertEqual(len(seen),3)

    def test_internal_working_copy_mutation_rolls_back(self):
        real=admission.verify_source_binding
        def changed(**kwargs):
            result=real(**kwargs)
            if result[0]:
                kwargs["runtime"]["minimum_version"]=[14,1,0]
            return result
        with patch.object(admission,"verify_source_binding",side_effect=changed):
            self.assertEqual(self.f.verify(),
                (False,"CONSTITUTIONAL_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.f.unchanged()

    def test_external_mutation_before_commit_rolls_back(self):
        real=admission.enqueue_in_transaction
        def changed(*args,**kwargs):
            result=real(*args,**kwargs)
            self.f.r.config["minimum_version"]=[14,1,0]
            return result
        with patch.object(admission,"enqueue_in_transaction",side_effect=changed):
            self.assertEqual(self.f.verify(),
                (False,"CONSTITUTIONAL_EVIDENCE_IDENTITY_DIVERGENCE"))
        self.f.unchanged()
