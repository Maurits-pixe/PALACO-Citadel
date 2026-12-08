import unittest
from unittest.mock import patch
import visitcard_v161_replay_custody as replay
import visitcard_v156_evidence_custody as custody
import visitcard_v154_evidence_identity as identity
import visitcard_v151_source_admission as admission
import test_visitcard_v152_source_admission as fixture

class ReplayCustodyTests(unittest.TestCase):
    def setUp(self):
        self.args=dict(replay_parameters={
            "snapshots_by_generation":{0:{"db":b"snapshot"}},
            "attestations_by_generation":{0:{"pins":{"db":"a"*64}}}},
            previous_ledger=[],custody_keys={"a":b"a"*32},
            custody_signatures={"a":"signature"},
            pinned_previous_sha256="b"*64,pinned_ledger_sha256="c"*64)

    def test_integer_generation_roundtrip(self):
        normalized=replay.replay_input(**self.args)
        frozen,pin=custody.capture(**normalized)
        copy=custody.materialize(frozen)
        self.assertEqual(replay.replay_parameters_from_snapshot(copy),self.args["replay_parameters"])
        self.assertEqual(identity.evidence_identity(**copy),pin)
        self.assertIs(type(next(iter(replay.replay_parameters_from_snapshot(copy)["snapshots_by_generation"]))),int)

    def test_invalid_generation_keys(self):
        for key in (True,"0",-1,8192):
            with self.subTest(key=key):
                self.args["replay_parameters"]["snapshots_by_generation"]={key:{}}
                with self.assertRaises(ValueError):
                    replay.replay_input(**self.args)

    def test_generation_snapshot_detachment(self):
        normalized=replay.replay_input(**self.args)
        frozen,pin=custody.capture(**normalized)
        self.args["replay_parameters"]["snapshots_by_generation"][0]["db"]=b"changed"
        copy=custody.materialize(frozen)
        self.assertEqual(identity.evidence_identity(**copy),pin)
        self.assertEqual(replay.replay_parameters_from_snapshot(copy)["snapshots_by_generation"][0]["db"],b"snapshot")

    def test_global_budget_exact(self):
        # Root mapping plus three string keys and three bytes: seven frames.
        limit=7*9+8+len("markerruntimesource")+3*10
        with patch.object(identity,"MAX_BYTES",limit):
            replay.global_identity(b"a"*10,b"b"*10,b"c"*10)
        with patch.object(identity,"MAX_BYTES",limit-1):
            with self.assertRaises(ValueError):
                replay.global_identity(b"a"*10,b"b"*10,b"c"*10)

    def test_global_role_binding(self):
        self.assertNotEqual(replay.global_identity({"x":1},{},{}),
                            replay.global_identity({},{"x":1},{}))

    def test_execution_denied(self):
        self.assertFalse(replay.execution_permitted())

class HistoricalTransactionTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.SourceAdmissionTests("test_authentic_source_admission")
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.args=self.f.r.f.f.base.f.args

    def reject_mutation(self,mutate):
        real=admission.verify_quarantine_replay
        def changed(**kwargs):
            result=real(**kwargs)
            if result[0]:
                mutate()
            return result
        with patch.object(admission,"verify_quarantine_replay",side_effect=changed):
            self.assertEqual(self.f.verify(),(False,"HISTORICAL_REPLAY_EVIDENCE_DIVERGENCE"))
        self.f.unchanged()

    def test_custody_keys_mutation(self):
        self.reject_mutation(lambda:self.args["custody_keys"].update(unexpected=b"x"*32))

    def test_custody_signatures_mutation(self):
        self.reject_mutation(lambda:self.args["custody_signatures"].update(unexpected="changed"))

    def test_previous_ledger_mutation(self):
        self.reject_mutation(lambda:self.args["previous_ledger"].append({"unexpected":True}))

    def test_replay_history_pin_mutation(self):
        self.reject_mutation(lambda:self.args["replay_parameters"].update(pinned_history_sha256="0"*64))

    def test_replay_working_copy_detached(self):
        real=admission.verify_quarantine_replay
        def checked(**kwargs):
            for field in ("replay_parameters","previous_ledger","custody_keys","custody_signatures"):
                self.assertIsNot(kwargs[field],self.args[field])
            return real(**kwargs)
        with patch.object(admission,"verify_quarantine_replay",side_effect=checked):
            self.assertTrue(self.f.verify()[0])

    def test_historical_mutation_after_enqueue(self):
        real=admission.enqueue_in_transaction
        def changed(*args,**kwargs):
            result=real(*args,**kwargs)
            self.args["custody_signatures"].update(unexpected="changed")
            return result
        with patch.object(admission,"enqueue_in_transaction",side_effect=changed):
            self.assertEqual(self.f.verify(),(False,"HISTORICAL_REPLAY_EVIDENCE_DIVERGENCE"))
        self.f.unchanged()
