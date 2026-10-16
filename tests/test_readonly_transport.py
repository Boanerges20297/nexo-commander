"""Zero-network transport gates for signed read-only NEXO jobs."""
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
import uuid
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"gateway"))
sys.path.insert(0,str(ROOT/"scripts"))
import device_registry
import file_jobs
import nexo_maintenance_client as local
import nexo_linux_agent as linux


class SignedTransportTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.original_db=device_registry.DB
        device_registry.DB=Path(self.temp.name)/"registry.sqlite"
        self.envelope={"claims":{"operation":"git.status"},"signature":"signed"}
        self.plan=str(uuid.uuid4())
        self.challenge=str(uuid.uuid4())

    def tearDown(self):
        device_registry.DB=self.original_db
        self.temp.cleanup()

    def test_windows_and_unsafe_fields_cannot_receive_broker_jobs(self):
        windows=str(uuid.uuid4())
        device_registry.enroll_once(windows,"STI01","Windows","f"*64)
        device_registry.heartbeat(windows,"f"*64,"0.4.1")
        with patch.dict(os.environ,{"NEXO_READONLY_EXEC_ENABLED":"yes"}):
            invalid=[
                ("readonly_prepare","Desktop/test",{"envelope":self.envelope}),
                ("readonly_prepare","",{"envelope":self.envelope,"argv":["sh"]}),
                ("readonly_complete","",{"challenge_id":"not-uuid",
                    "response":{},"envelope":self.envelope}),
                ("readonly_complete","",{"challenge_id":self.challenge,
                    "response":{},"envelope":self.envelope,"path":"/etc"})]
            for op,path,kwargs in invalid:
                self.assertIn("error",file_jobs.queue_and_wait(
                    op,path,windows,**kwargs))
            self.assertIn("error",file_jobs.queue_and_wait(
                "readonly_prepare","",windows,envelope=self.envelope))
        with patch.dict(os.environ,{"NEXO_READONLY_EXEC_ENABLED":"no"}):
            self.assertIn("error",file_jobs.queue_and_wait(
                "readonly_prepare","",windows,envelope=self.envelope))

    def test_linux_agent_requires_its_own_flag(self):
        job={"operation":"readonly_prepare","path":"",
             "envelope":self.envelope}
        with patch.dict(os.environ,{"NEXO_READONLY_EXEC_ENABLED":"no"}), patch.object(
             local,"bridge") as bridged:
            self.assertIn("error",linux.handle(job))
            bridged.assert_not_called()
        with patch.dict(os.environ,{"NEXO_READONLY_EXEC_ENABLED":"yes"}), patch.object(
             local,"bridge",return_value={"error":"Broker not staged"}) as bridged:
            self.assertIn("error",linux.handle(job))
            bridged.assert_called_once_with(job)

    def test_unix_client_forwards_only_exact_readonly_operation(self):
        sock=Path(self.temp.name)/"readonly.sock"
        server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        server.bind(str(sock))
        server.listen(1)
        server.settimeout(4)
        seen=[]
        def reply():
            try:
                conn,_=server.accept()
                with conn:
                    raw=bytearray()
                    while True:
                        piece=conn.recv(4096)
                        if not piece:break
                        raw.extend(piece)
                    seen.append(json.loads(raw))
                    conn.sendall(json.dumps({"state":"succeeded","executed":True,
                        "modified":False,"operation":"git.status",
                        "target":"nexo-commander","output":""}).encode())
            finally:
                server.close()
        th=threading.Thread(target=reply,daemon=True)
        th.start()
        with patch.dict(os.environ,{"NEXO_READONLY_EXEC_ENABLED":"yes"}), patch.object(
             local,"SOCKET",sock):
            result=local.bridge({"operation":"readonly_complete",
                    "path":"","job_id":str(uuid.uuid4()),
                    "challenge_id":self.challenge,
                    "response":{"id":"test"},"envelope":self.envelope})
        th.join(5)
        self.assertFalse(th.is_alive())
        self.assertTrue(result["executed"],result)
        self.assertFalse(result["modified"])
        self.assertEqual(seen[0]["action"],"readonly_complete")
        self.assertEqual(seen[0]["envelope"],self.envelope)
        self.assertNotIn("argv",seen[0])
        self.assertNotIn("job_id",seen[0])

    def test_local_client_rejects_injection_and_flag_disabled(self):
        with patch.dict(os.environ,{"NEXO_READONLY_EXEC_ENABLED":"no"}):
            self.assertIn("error",local.bridge({
                "operation":"readonly_prepare","path":"",
                "envelope":self.envelope}))
        with patch.dict(os.environ,{"NEXO_READONLY_EXEC_ENABLED":"yes"}):
            self.assertIn("error",local.bridge({
                "operation":"readonly_prepare","path":"/etc/passwd",
                "envelope":self.envelope}))
            self.assertIn("error",local.bridge({
                "operation":"readonly_prepare","path":"",
                "envelope":self.envelope,"argv":["rm","-rf","/"]}))
            self.assertIn("error",local.bridge({
                "operation":"readonly_complete","path":"",
                "challenge_id":"invalid",
                "response":{},"envelope":self.envelope}))
            self.assertIn("error",local.bridge({
                "operation":"readonly_prepare","path":"",
                "job_id":"invalid",
                "envelope":self.envelope}))


if __name__=="__main__":
    unittest.main()
