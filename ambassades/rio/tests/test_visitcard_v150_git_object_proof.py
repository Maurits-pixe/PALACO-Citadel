"""Independent Git object encoding fixtures; no verifier hash helper in construction."""
import hashlib
import unittest
from unittest.mock import patch
import visitcard_v149_git_object_proof as proof
import visitcard_v147_source_provenance as source
from visitcard_v74_trusted_time import _digest

def oid(kind,data):
    return hashlib.sha1(("%s %d"%(kind,len(data))).encode()+bytes([0])+data).hexdigest()

def tree(entries):
    return b"".join(mode+b" "+name+bytes([0])+bytes.fromhex(value)
        for mode,name,value in sorted(entries,key=lambda r:r[1]+(b"/" if r[0]==b"40000" else b"")))

class GitObjectProofTests(unittest.TestCase):
    def setUp(self):
        self.files={name:b"pass\n" for name in source.ROOTS}
        self.files[sorted(source.ROOTS)[0]]=b"import visitcard_fixture\n"
        self.files["visitcard_fixture.py"]=b"value=1\n"
        self.graph_pin=_digest(source.graph(self.files))
        self.build()

    def build(self,*,mode=b"100644",rename=False,duplicate=False,reverse=False,
              directory_mode=b"40000"):
        entries=[(mode if name=="visitcard_fixture.py" else b"100644",
                  (b"other.py" if rename and name=="visitcard_fixture.py" else name.encode()),
                  oid("blob",data)) for name,data in self.files.items()]
        if duplicate:
            entries.append(entries[0])
        leaf=tree(entries)
        if reverse:
            leaf=b"".join(tree([e]) for e in sorted(entries,key=lambda e:e[1],reverse=True))
        leaf_id=oid("tree",leaf)
        middle=tree([(directory_mode,b"rio",leaf_id)])
        middle_id=oid("tree",middle)
        root=tree([(b"40000",b"ambassades",middle_id)])
        root_id=oid("tree",root)
        self.trees={leaf_id:leaf,middle_id:middle,root_id:root}
        self.commit=(("tree "+root_id+"\nauthor Test <test@example.invalid> 1 +0000\n"
                      "committer Test <test@example.invalid> 1 +0000\n\nfixture\n").encode())
        self.commit_id=oid("commit",self.commit)

    def verify(self,**changes):
        args=dict(commit_sha=self.commit_id,expected_commit_sha=self.commit_id,
            commit_bytes=self.commit,trees=self.trees,files=self.files,
            expected_graph_sha256=self.graph_pin)
        args.update(changes)
        return proof.verify_git_source(**args)

    def test_valid_independent_git_objects(self):
        self.assertEqual(self.verify(),(True,"VERIFIED_GIT_SOURCE_OBJECTS_INFORMATIONAL_HOLD"))

    def test_commit_pin_mismatch(self):
        self.assertEqual(self.verify(expected_commit_sha="0"*40),(False,"GIT_COMMIT_PIN_MISMATCH"))

    def test_commit_byte_mutation(self):
        self.assertFalse(self.verify(commit_bytes=self.commit+b"!")[0])

    def test_tree_byte_mutation(self):
        trees=dict(self.trees)
        key=next(iter(trees))
        trees[key]+=b"!"
        self.assertFalse(self.verify(trees=trees)[0])

    def test_missing_tree(self):
        trees=dict(self.trees)
        del trees[next(iter(trees))]
        self.assertFalse(self.verify(trees=trees)[0])

    def test_unrelated_tree(self):
        trees=dict(self.trees)
        trees[oid("tree",b"")]=b""
        self.assertFalse(self.verify(trees=trees)[0])

    def test_blob_mutation_with_recomputed_graph_pin(self):
        files=dict(self.files)
        files["visitcard_fixture.py"]=b"value=2\n"
        self.assertEqual(self.verify(files=files,expected_graph_sha256=_digest(source.graph(files))),
            (False,"GIT_SOURCE_BLOB_MISMATCH"))

    def test_wrong_graph_pin(self):
        self.assertEqual(self.verify(expected_graph_sha256="0"*64),(False,"GIT_SOURCE_GRAPH_PIN_MISMATCH"))

    def test_path_substitution(self):
        self.build(rename=True)
        self.assertFalse(self.verify()[0])

    def test_symlink_rejected(self):
        self.build(mode=b"120000")
        self.assertEqual(self.verify(),(False,"GIT_SOURCE_BLOB_MISMATCH"))

    def test_submodule_rejected(self):
        self.build(mode=b"160000")
        self.assertFalse(self.verify()[0])

    def test_directory_mode_rejected(self):
        self.build(directory_mode=b"100644")
        self.assertEqual(self.verify(),(False,"GIT_SOURCE_DIRECTORY_INVALID"))

    def test_duplicate_tree_entry(self):
        self.build(duplicate=True)
        self.assertFalse(self.verify()[0])

    def test_noncanonical_tree_order(self):
        self.build(reverse=True)
        self.assertFalse(self.verify()[0])

    def test_exact_total_object_budget(self):
        total=len(self.commit)+sum(map(len,self.trees.values()))+sum(map(len,self.files.values()))
        with patch.object(proof,"MAX_OBJECT_BYTES",total):
            self.assertTrue(self.verify()[0])
        with patch.object(proof,"MAX_OBJECT_BYTES",total-1):
            self.assertEqual(self.verify(),(False,"GIT_OBJECT_BUDGET_EXCEEDED"))

    def test_cumulative_tree_entry_budget(self):
        with patch.object(proof,"MAX_ENTRIES",len(self.files)+1):
            self.assertFalse(self.verify()[0])
        with patch.object(proof,"MAX_ENTRIES",len(self.files)+2):
            self.assertTrue(self.verify()[0])

    def test_execution_denied(self):
        self.assertFalse(proof.execution_permitted())
