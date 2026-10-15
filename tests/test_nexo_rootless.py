"""Rootless NEXO + read-only observer regression tests."""
from pathlib import Path
import importlib
import os
import pwd
import socket
from contextlib import contextmanager
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

BASE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(BASE/"scripts"))
import nexo_readonly_broker as broker
import nexo_linux_diagnostics as diagnostics
import nexo_linux_agent as agent
import install_nexo_rootless as installer


@contextmanager
def socket_pair():
    left, right = socket.socketpair()
    try:
        yield left, right
    finally:
        left.close()
        right.close()


class BrokerTests(unittest.TestCase):
    def test_readonly_exact_argv(self):
        for item in broker.ALLOWED:
            self.assertTrue(broker.allowed(list(item)))
        for denied in (["docker","restart","nexo-gateway"],
                       ["docker","exec","nexo-gateway","id"],
                       ["docker","ps","--format","{{json .}}"],
                       ["journalctl","--unit=ssh.service","--no-pager"],
                       ["sh","-c","id"],
                       ["python3","-c","print(1)"]):
            self.assertFalse(broker.allowed(denied),denied)
            with self.assertRaises(ValueError):
                broker.inspect(denied)

    def test_observer_process_is_exact_not_shell(self):
        class Done:
            returncode=0
            stdout="nexo-gateway Up (healthy)"
            stderr=""
        with patch.object(broker.subprocess,"run",return_value=Done()) as run:
            reply=broker.inspect(["docker","ps"])
            self.assertEqual(reply["exit_code"],0)
            argv,kwargs=run.call_args
            self.assertEqual(argv[0],["/usr/bin/docker","ps"])
            self.assertIs(kwargs["shell"],False)
            self.assertEqual(kwargs["timeout"],8)
            self.assertEqual(kwargs["env"]["DOCKER_CONFIG"],"/nonexistent")
            self.assertNotIn("PYTHONPATH",kwargs["env"])

    def test_peer_credentials_are_independently_checked(self):
        with socket_pair() as (a,b):
            a.shutdown(socket.SHUT_WR)
            with patch.object(broker,"peer_uid",return_value=1234):
                answer=broker.handle(a,uid=1235)
            self.assertEqual(answer,{"error":"Peer not authorized"})

    def test_correct_peer_restricted_to_allowed_command(self):
        with socket_pair() as (a,b):
            b.sendall(b'{"argv":["docker","restart","nexo-gateway"]}')
            b.shutdown(socket.SHUT_WR)
            with patch.object(broker,"peer_uid",return_value=1234):
                reply=broker.handle(a,uid=1234)
            self.assertIn("error",reply)

    def test_oversized_request_is_rejected(self):
        with socket_pair() as (a,b):
            b.sendall(b'x'*2500)
            b.shutdown(socket.SHUT_WR)
            with patch.object(broker,"peer_uid",return_value=1234):
                reply=broker.handle(a,uid=1234)
            self.assertIn("error",reply)

    def test_invalid_json_and_shape_rejected(self):
        for payload in (b'{',b'[]',b'{"argv":["docker","ps"],"extra":1}'):
            with socket_pair() as (a,b):
                b.sendall(payload)
                b.shutdown(socket.SHUT_WR)
                with patch.object(broker,"peer_uid",return_value=1234):
                    response=broker.handle(a,uid=1234)
                self.assertIn("error",response)

    def test_privileged_inventory_routed_to_broker(self):
        called=[]
        def observer(argv):
            called.append(argv)
            return {"exit_code":0,"stdout":"nexo-gateway","stderr":"","truncated":False}
        with patch.object(diagnostics,"observe_privileged",side_effect=observer):
            response=diagnostics.run_diagnostic(["docker","ps"],
                                      Path("/opt/nexo-commander"),5)
        self.assertEqual(called,[["docker","ps"]])
        self.assertEqual(response["exit_code"],0)
        self.assertIn("duration_ms",response)

    def test_mutation_refused_before_socket(self):
        with patch.object(diagnostics,"observe_privileged") as observe:
            with self.assertRaises(ValueError):
                diagnostics.run_diagnostic(["docker","stop","nexo-gateway"],
                                            Path("/opt/nexo-commander"),2)
            observe.assert_not_called()

    def test_agent_requires_systemd_credential_when_migrated(self):
        with patch.dict(os.environ,{"NEXO_REQUIRE_CREDENTIALS":"1"},clear=True):
            with self.assertRaises(RuntimeError):
                agent.agent_config_path()
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ,{"NEXO_REQUIRE_CREDENTIALS":"1",
                                        "CREDENTIALS_DIRECTORY":directory},clear=True):
                self.assertEqual(agent.agent_config_path(),
                                 Path(directory)/"agent.json")

    def test_observer_waits_for_unix_listener_before_probe(self):
        with patch.object(installer.Path,"is_socket",return_value=True), \
             patch.object(installer.time,"sleep") as sleep:
            installer.wait_observer_ready()
        sleep.assert_called_once_with(0.25)

    def test_probe_surfaces_remote_error_instead_of_traceback_only(self):
        class Failed:
            returncode=1
            stdout=""
            stderr="PermissionError: observer socket denied"
        with patch.object(installer,"run",return_value=Failed()):
            with self.assertRaisesRegex(RuntimeError,"observer socket denied"):
                installer.probe_observer()

    def test_probe_accepts_only_valid_readonly_result(self):
        class Passed:
            returncode=0
            stdout='{"exit_code":0,"stdout":"nexo-gateway Up (healthy)","stderr":""}'
            stderr=""
        with patch.object(installer,"run",return_value=Passed()):
            installer.probe_observer()
        class Denied:
            returncode=0
            stdout='{"error":"Observer refused request: PermissionError"}'
            stderr=""
        with patch.object(installer,"run",return_value=Denied()):
            with self.assertRaises(RuntimeError):
                installer.probe_observer()

    def test_systemd_migration_config_is_hardened(self):
        unit=(BASE/"systemd"/"nexo-agent-rootless.conf").read_text()
        self.assertIn("User=nexo-agent",unit)
        self.assertIn("Group=nexo-agent",unit)
        self.assertIn("LoadCredential=agent.json:/etc/nexo/linux-agent.json",unit)
        self.assertIn("NEXO_REQUIRE_CREDENTIALS=1",unit)
        self.assertIn("CapabilityBoundingSet=",unit)
        observer=(BASE/"systemd"/"nexo-readonly-observer.service").read_text()
        self.assertIn("User=root",observer)
        self.assertIn("Group=nexo-agent",observer)
        self.assertIn("RestrictAddressFamilies=AF_UNIX",observer)
        self.assertNotIn("DockerSocket=",unit)
        self.assertNotIn("SupplementaryGroups=docker",unit)


if __name__=="__main__":
    unittest.main()
