import sys
import unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import visitcard_v102_archive_replay as m
from visitcard_v102_archive_wire import decode_v99

class ReplayTests(unittest.TestCase):
    def setUp(self):
        self.roster={"a":"11"*32,"b":"22"*32}
        self.succession={"initial_roster":self.roster,"history":[]}
        self.entries=[{"generation":0,"boundary_signatures":{},
            "archive":{"archive_keys":self.roster,
                "previous_checkpoint_sha256":m.GENESIS,
                "pinned_checkpoint_sha256":"a"*64,
                "alternate_observations":[],
                "v99_parameters":{"historical_conflict_ledger":[]}}}]
    def verify(self, previous=None, **kw):
        previous=[] if previous is None else previous
        args=dict(succession=self.succession,checkpoints=self.entries,
                  previous_checkpoints=previous,pinned_previous_sha256=m._digest(previous),
                  pinned_history_sha256=m._digest(self.entries))
        args.update(kw)
        with patch.object(m,"verify_archive_succession",return_value=(True,"OK")), \
             patch.object(m,"verify_conflict_archive",return_value=(True,"OK")):
            return m.verify_archive_replay(**args)[0]
    def test_valid_genesis(self):
        self.assertTrue(self.verify())
    def test_wrong_generation(self):
        self.entries[0]["generation"]=True
        self.assertFalse(self.verify())
    def test_wrong_predecessor(self):
        self.entries[0]["archive"]["previous_checkpoint_sha256"]="b"*64
        self.assertFalse(self.verify())
    def test_wrong_roster(self):
        self.entries[0]["archive"]["archive_keys"]={}
        self.assertFalse(self.verify())
    def test_wrong_history_pin(self):
        self.assertFalse(self.verify(pinned_history_sha256="b"*64))
    def test_missing_generation(self):
        self.succession["history"]=[{}]
        self.assertFalse(self.verify())
    def test_genesis_boundary(self):
        self.entries[0]["boundary_signatures"]={"a":"fake"}
        self.assertFalse(self.verify())
    def test_execution_denied(self):
        self.assertFalse(m.execution_permitted())
    def test_wire_bytes(self):
        self.assertEqual(decode_v99({"key":{"$bytes":"ab"}}),{"key":b"\xab"})
    def test_wire_naive_time(self):
        with self.assertRaises(ValueError):
            decode_v99({"time":{"$datetime":"2026-01-01T00:00:00"}})
    def test_wire_ambiguous_tag(self):
        with self.assertRaises(ValueError):
            decode_v99({"key":{"$bytes":"ab","extra":1}})
