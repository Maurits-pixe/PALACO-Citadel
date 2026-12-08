import sqlite3
import sys
import unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from visitcard_v111_runtime import bind_runtime, PATH, execution_permitted

class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.runtime={}
        for role in ("handoff_db","retention_db","challenge_db"):
            db=sqlite3.connect(":memory:")
            self.addCleanup(db.close)
            db.execute("PRAGMA query_only=ON")
            self.runtime[role]=db
        self.decoded={}
        node=self.decoded
        for field in PATH:
            node[field]={}
            node=node[field]
        self.node=node
        node["v82_parameters"]={}
    def test_exact_roles(self):
        self.assertIs(bind_runtime(self.decoded,self.runtime),self.decoded)
        self.assertIs(self.node["v82_parameters"]["handoff_db"],self.runtime["handoff_db"])
        for role in ("retention_db","challenge_db"):
            self.assertIs(self.node[role],self.runtime[role])
    def test_archive_injection_denied(self):
        self.node["retention_db"]="untrusted"
        with self.assertRaises(ValueError):
            bind_runtime(self.decoded,self.runtime)
    def test_missing_role_denied(self):
        del self.runtime["challenge_db"]
        with self.assertRaises(ValueError):
            bind_runtime(self.decoded,self.runtime)
    def test_duplicate_connection_denied(self):
        self.runtime["challenge_db"]=self.runtime["retention_db"]
        with self.assertRaises(ValueError):
            bind_runtime(self.decoded,self.runtime)
    def test_writable_connection_denied(self):
        self.runtime["handoff_db"].execute("PRAGMA query_only=OFF")
        with self.assertRaises(ValueError):
            bind_runtime(self.decoded,self.runtime)
    def test_active_transaction_denied(self):
        self.runtime["retention_db"].execute("BEGIN")
        with self.assertRaises(ValueError):
            bind_runtime(self.decoded,self.runtime)
    def test_execution_denied(self):
        self.assertFalse(execution_permitted())
