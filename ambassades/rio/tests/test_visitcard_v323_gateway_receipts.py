"""Atomic gateway receipts on real file-backed SQLite and Unix socketpairs."""
import socket
import sqlite3
import threading
import time
import unittest
from unittest.mock import patch

import test_visitcard_v322_service_gateway as fixture
import test_visitcard_v310_authority_succession as helpers
import test_visitcard_v308_recovery_succession as public
import visitcard_v322_service_gateway as wire
import visitcard_v320_exclusive_runtime as runtime
import visitcard_v319_runtime_enforcement as old
import visitcard_v323_gateway_receipts as candidate
from test_visitcard_v280_rotated_custody_continuity import sign
from visitcard_v173_state_transition import roster
from visitcard_v288_producer_journal import _hash
from visitcard_v291_publication_history import _envelope
from visitcard_witness_enrollment import _canonical


class GatewayReceiptTests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.ServiceGatewayTests()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.receipts=helpers.pair("receipts323")
        self.request_pin=None

    def args(self,**changes):
        a=self.f.args()
        rk=public.public(self.receipts)
        p=candidate._policy(a["args"],a["expected_activation_sha256"],
            a["expected_attestation_sha256"],a["peer_uid"],a["peer_gid"],
            a["client_keys"],a["gateway_keys"],rk)
        p.update(changes)
        raw=_canonical(sign(p,self.f.gateway,candidate.DOMAIN))
        return dict(a,receipt_keys=rk,receipt_roster_pin=roster(rk),policy_raw=raw,
            expected_policy_sha256=_hash(raw),
            receipt_signer=lambda p:_canonical(sign(p,self.receipts,candidate.RECEIPT)))

    def exchange(self,a,event=None,changes=None,drop=False):
        event=self.f.event() if event is None else event
        left,right=socket.socketpair()
        results=[]
        thread=threading.Thread(target=lambda:results.append(candidate.serve_one(conn=left,**a)))
        thread.start()
        self.request_pin=None
        response=None
        try:
            d=time.monotonic()+15
            try:
                hello=_envelope(wire._read(right,d),wire.MAX_FRAME)
                p=candidate.request_subject(policy_pin=hello["policy_sha256"],
                    challenge=hello["challenge"],event=event)
                p.update(changes or {})
                raw=_canonical(sign(p,self.f.client,candidate.REQUEST))
                self.request_pin=_hash(raw)
                wire._send(right,raw,d)
                if not drop:
                    response=wire._read(right,time.monotonic()+30)
            except (OSError,ValueError):
                response=None
        finally:
            right.close()
            thread.join(35)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(results),1)
        return results[0],response

    def recovery(self,a,end,**changes):
        b=dict(a)
        b.pop("receipt_signer")
        b.pop("policy_raw")
        b["args"]=self.f.f.args(1,end)["args"]
        b["expected_request_sha256"]=self.request_pin
        b.update(changes)
        return candidate.recover(**b)

    def committed(self,a=None):
        a=self.args() if a is None else a
        result,response=self.exchange(a)
        self.assertEqual(result[:2],(True,candidate.COMMITTED))
        self.assertEqual(result[2],response)
        p=_envelope(response,candidate.MAX_RECEIPT)["payload"]
        self.assertEqual(p["request_sha256"],self.request_pin)
        self.assertEqual(p["go13"],"HOLD")
        self.assertEqual(p["authorization"],"DENY")
        return a,response,p["entry_sha256"]

    def counts(self):
        with sqlite3.connect(self.f.f.path) as db:
            n=db.execute("SELECT count(*) FROM "+old.TABLE).fetchone()[0]
            m=db.execute("SELECT count(*) FROM "+runtime.PERMITS).fetchone()[0]
            exists=db.execute("SELECT 1 FROM sqlite_master WHERE name=?",(candidate.TABLE,)).fetchone()
            s=db.execute("SELECT count(*) FROM "+candidate.TABLE).fetchone()[0] if exists else 0
            return n,m,s

    def test_exact_receipt_and_reopen(self):
        a,response,end=self.committed()
        self.assertEqual(self.counts(),(1,1,1))
        self.assertEqual(self.recovery(a,end),(True,candidate.COMMITTED,response))
        self.assertFalse(candidate.execution_permitted())

    def test_lost_response_reconciled_without_append(self):
        a=self.args()
        send=wire._send
        def fail_response(conn,raw,deadline):
            if conn is not None and b'"signatures"' in raw and b'COMMITTED-RECEIPT' in raw:
                raise BrokenPipeError("simulated delivery loss")
            return send(conn,raw,deadline)
        with patch.object(wire,"_send",side_effect=fail_response):
            result,response=self.exchange(a)
        self.assertEqual(result,(False,candidate.INDETERMINATE,None))
        self.assertIsNone(response)
        self.assertEqual(self.counts(),(1,1,1))
        with sqlite3.connect(self.f.f.path) as db:
            end=db.execute("SELECT entry_pin FROM "+old.TABLE).fetchone()[0]
        self.assertTrue(self.recovery(a,end)[0])
        self.assertEqual(self.counts(),(1,1,1))

    def test_invalid_receipt_signature_rolls_back_everything(self):
        a=self.args()
        a["receipt_signer"]=lambda p:_canonical(sign(p,self.f.client,candidate.RECEIPT))
        self.assertFalse(self.exchange(a)[0][0])
        self.assertEqual(self.counts(),(0,0,0))

    def test_signer_failure_rolls_back_everything(self):
        a=self.args()
        def fail(p):
            raise ValueError("signer refused")
        a["receipt_signer"]=fail
        self.assertFalse(self.exchange(a)[0][0])
        self.assertEqual(self.counts(),(0,0,0))

    def test_validly_signed_wrong_receipt_payload_rolls_back(self):
        a=self.args()
        a["receipt_signer"]=lambda p:_canonical(sign(dict(p,authorization="ALLOW"),self.receipts,candidate.RECEIPT))
        self.assertFalse(self.exchange(a)[0][0])
        self.assertEqual(self.counts(),(0,0,0))

    def test_invalid_permit_cannot_create_session(self):
        e=self.f.event()
        e["permit"]="7b7d"
        self.assertFalse(self.exchange(self.args(),e)[0][0])
        self.assertEqual(self.counts(),(0,0,0))

    def test_receipt_role_reuse(self):
        self.receipts=self.f.client
        self.assertFalse(self.exchange(self.args())[0][0])
        self.assertEqual(self.counts(),(0,0,0))

    def test_stale_policy_cannot_reappend(self):
        a,_,_=self.committed()
        self.assertFalse(self.exchange(a)[0][0])
        self.assertEqual(self.counts(),(1,1,1))

    def test_unknown_request_never_recovered(self):
        a,_,end=self.committed()
        self.assertEqual(self.recovery(a,end,expected_request_sha256="f"*64),
            (False,candidate.INDETERMINATE,None))

    def test_wrong_policy_pin_recovery_refused(self):
        a,_,end=self.committed()
        self.assertFalse(self.recovery(a,end,expected_policy_sha256="f"*64)[0])

    def test_session_no_replace_or_delete(self):
        self.committed()
        with sqlite3.connect(self.f.f.path) as db:
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("INSERT OR REPLACE INTO "+candidate.TABLE+" SELECT * FROM "+candidate.TABLE)
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("DELETE FROM "+candidate.TABLE)
        self.assertEqual(self.counts(),(1,1,1))

    def test_schema_tamper_refuses_recovery(self):
        a,_,end=self.committed()
        with sqlite3.connect(self.f.f.path) as db:
            db.execute("DROP TRIGGER "+candidate.TABLE+"_no_update")
        self.assertFalse(self.recovery(a,end)[0])

    def test_wrong_challenge_refuses_before_write(self):
        self.assertFalse(self.exchange(self.args(),changes={"challenge":"f"*64})[0][0])
        self.assertEqual(self.counts(),(0,0,0))

    def test_stale_recovery_anchor_refused(self):
        a,_,end=self.committed()
        self.assertFalse(self.recovery(a,end,args=a["args"])[0])
