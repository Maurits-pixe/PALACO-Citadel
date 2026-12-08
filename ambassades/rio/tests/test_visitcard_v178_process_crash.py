"""Abrupt subprocess exit at real active admission transaction boundaries.

Historical replay uses the existing isolated test fixture. Process termination
is not a simulation of hardware power failure or disk-controller failure.
"""
import os
import json
import base64
from contextlib import closing
import visitcard_v165_evidence_checkpoint as checkpoint
import visitcard_v126_consumption_highwater as highwater
from visitcard_v74_trusted_time import _digest
from visitcard_witness_enrollment import _canonical
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import test_visitcard_v177_atomic_active as fixture
import visitcard_v151_source_admission as admission

TABLES=("rio_v124_consumed","rio_v130_publications","rio_v132_ack","rio_v163_evidence")

def counts(db):
    return tuple(db.execute("SELECT count(*) FROM main."+t).fetchone()[0] for t in TABLES)

def crash_worker(path,phase,mode):
    f=fixture.AtomicActiveTests("test_active_atomic_commit")
    f.setUp()
    f.db.execute("PRAGMA journal_mode="+mode)
    f.db.execute("PRAGMA synchronous=FULL")
    # Keep a durable pre-transaction copy outside the child fixture directory.
    target=sqlite3.connect(path)
    f.db.backup(target)
    target.execute("PRAGMA journal_mode="+mode)
    target.execute("PRAGMA synchronous=FULL")
    f.db=target
    # Derive the expected new history from the signed receipt and the
    # independently constructed request, not from recovered database rows.
    import visitcard_v130_publication_outbox as outbox
    next_history=f.history+[dict(sequence=3,challenge=f.base.f.args["challenge"],
        receipt_sha256=_digest(f.base.f.args["receipt"]))]
    request=outbox.request(identity=f.c.identity,
        prior_checkpoint_sha256=f.hw["pinned_checkpoint_sha256"],
        previous_history=f.history,next_history=next_history)
    def write_anchor(history,hw):
        p=checkpoint.subject(f.c.identity,2,history,f.c.cp["history"] if len(history)>1 else [],
            f.c.cp["pinned_checkpoint_sha256"] if len(history)>1 else f.c.cp["pinned_previous_checkpoint_sha256"])
        env=f.c.envelope(p,checkpoint.DOMAIN,f.c.f.private)
        cp=dict(identity=f.c.identity,start=2,history=history,
            previous_history=f.c.cp["history"] if len(history)>1 else [],
            pinned_previous_checkpoint_sha256=p["previous_checkpoint_sha256"],
            checkpoint=env,pinned_checkpoint_sha256=_digest(env),
            witness_keys={n:k.hex() for n,k in f.c.cp["witness_keys"].items()})
        hw=dict(hw,witness_keys={n:k.hex() for n,k in hw["witness_keys"].items()})
        with open(str(path)+".anchor","w",encoding="utf-8") as file:
            json.dump(dict(checkpoint=cp,highwater=hw),file)
            file.flush()
            os.fsync(file.fileno())
    write_anchor(f.c.cp["history"],f.hw)
    original=admission.append_evidence
    def append(*args,**kwargs):
        if phase=="before-journal":
            os._exit(71)
        original(*args,**kwargs)
        if phase=="after-journal":
            os._exit(71)
        if phase=="after-commit":
            # The journal's global identity is the value supplied by the actual
            # admission computation, not a value read back from SQLite.
            if kwargs["request_sha256"]!=_digest(request):
                raise AssertionError("request identity mismatch")
            row={k:kwargs[k] for k in checkpoint.FIELDS}
            write_anchor(f.c.cp["history"]+[row],
                f.base.checkpoint(next_history,f.history))
    with patch.object(admission,"append_evidence",side_effect=append):
        result=f.verify()
        if result!=(True,"GENERATION_RECEIPT_CONSUMED_PUBLICATION_QUEUED_HOLD"):
            raise AssertionError(result)
        if phase=="after-commit":
            os._exit(71)
    raise AssertionError("crash boundary not reached")

class ProcessCrashTests(unittest.TestCase):
    def run_boundary(self,phase,mode,expected):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/"crash.sqlite"
            env=dict(os.environ)
            env["PYTHONPATH"]=os.pathsep.join(str(Path(p).resolve()) for p in sys.path)
            result=subprocess.run([sys.executable,str(Path(__file__).resolve()),
                "--crash-worker",str(path),phase,mode],env=env,
                capture_output=True,text=True,timeout=60)
            self.assertEqual(result.returncode,71,result.stdout+result.stderr)
            self.assertTrue(path.is_file())
            with open(str(path)+".anchor",encoding="utf-8") as file:
                anchor=json.load(file)
            cp=anchor["checkpoint"]
            hw=anchor["highwater"]
            for config in (cp,hw):
                config["witness_keys"]={n:bytes.fromhex(k) for n,k in config["witness_keys"].items()}
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(checkpoint.verify_checkpoint(db=db,**cp),
                    (True,"VERIFIED_EVIDENCE_CHECKPOINT_INFORMATIONAL_HOLD"))
                self.assertEqual(highwater.verify_highwater(db=db,identity=cp["identity"],**hw),
                    (True,"VERIFIED_CONSUMPTION_HIGHWATER_INFORMATIONAL_HOLD"))
                self.assertFalse(checkpoint.verify_checkpoint(db=db,
                    **dict(cp,pinned_checkpoint_sha256="0"*64))[0])
                self.assertEqual(db.execute("PRAGMA quick_check").fetchall(),[("ok",)])
                self.assertEqual(counts(db),expected)
                self.assertEqual(db.execute("SELECT sequence FROM main.rio_v163_evidence ORDER BY sequence").fetchall(),
                    [(2,)] if expected[-1]==1 else [(2,),(3,)])
                self.assertEqual(db.execute("SELECT sequence FROM main.rio_v130_publications ORDER BY sequence").fetchall(),
                    [(i,) for i in range(1,expected[1]+1)])
                self.assertFalse(db.in_transaction)

    def test_delete_crash_before_journal(self):
        self.run_boundary("before-journal","DELETE",(2,2,2,1))

    def test_delete_crash_after_journal(self):
        self.run_boundary("after-journal","DELETE",(2,2,2,1))

    def test_delete_crash_after_commit(self):
        self.run_boundary("after-commit","DELETE",(3,3,2,2))

    def test_wal_crash_before_journal(self):
        self.run_boundary("before-journal","WAL",(2,2,2,1))

    def test_wal_crash_after_journal(self):
        self.run_boundary("after-journal","WAL",(2,2,2,1))

    def test_wal_crash_after_commit(self):
        self.run_boundary("after-commit","WAL",(3,3,2,2))

if __name__=="__main__":
    if len(sys.argv)==5 and sys.argv[1]=="--crash-worker":
        crash_worker(*sys.argv[2:])
    else:
        unittest.main()
