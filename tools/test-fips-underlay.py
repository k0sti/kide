#!/usr/bin/env python3
"""Opt-in real network-namespace tests: python3 tools/test-fips-underlay.py."""

import os
import shutil
import time
from pathlib import Path
import socket
import subprocess
import sys
import unittest


@unittest.skipUnless(sys.platform == "linux", "Linux network namespaces")
class Underlay(unittest.TestCase):
    def setUp(self):
        self.endpoint = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.endpoint.bind(("127.0.0.1", 0))
        self.endpoint.settimeout(4)
        self.addCleanup(self.endpoint.close)

    def start(self, program):
        peer = f"127.0.0.1:{self.endpoint.getsockname()[1]}"
        script = Path(__file__).with_name("fips-underlay.py")
        self.process = subprocess.Popen(
            [sys.executable, str(script), "--bind", "127.0.0.1:0",
             "--remote", peer, "--", sys.executable, "-c", program],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        self.addCleanup(self.stop)

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
        self.process.communicate(timeout=5)

    def test_round_trip_rejects_another_endpoint(self):
        self.start("import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
                   "s.bind(('127.0.0.1',2121)); s.settimeout(3); "
                   "s.sendto(b'request',('127.0.0.1',22121)); "
                   "assert s.recv(65535)==b'authorized reply'")
        packet, source = self.endpoint.recvfrom(65535)
        self.assertEqual(packet, b"request")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as stranger:
            stranger.sendto(b"wrong endpoint", source)
        self.endpoint.sendto(b"authorized reply", source)
        out, err = self.process.communicate(timeout=4)
        self.assertEqual(self.process.returncode, 0, (out, err))

    @unittest.skipUnless(shutil.which("nft"), "nft required for firewall disruption")
    def test_firewall_drop_recovers_without_restarting_bridge(self):
        self.start("import os,socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
                   "s.bind(('127.0.0.1',2121)); s.settimeout(4); "
                   "s.sendto(str(os.getpid()).encode(),('127.0.0.1',22121)); "
                   "assert s.recv(65535)==b'recovered'; "
                   "s.sendto(b'recovered',('127.0.0.1',22121)); "
                   "assert s.recv(65535)==b'ack'")
        packet, source = self.endpoint.recvfrom(65535)
        prefix = ["nsenter", "-t", str(int(packet)), "-U", "-n",
                  "--preserve-credentials", "--", shutil.which("nft")]
        def nft(*args):
            return subprocess.run(prefix+list(args),check=True,capture_output=True,
                                  text=True,timeout=2).stdout
        nft("add", "table", "inet", "disruption")
        nft("add", "chain", "inet", "disruption", "output",
            "{ type filter hook output priority -10; policy accept; }")
        nft("add", "rule", "inet", "disruption", "output",
            "udp", "dport", "2121", "counter", "drop")
        self.endpoint.sendto(b"blocked", source)
        until=time.monotonic()+2
        while "packets 0" in nft("list", "table", "inet", "disruption"):
            self.assertLess(time.monotonic(),until,"probe did not hit drop rule")
            time.sleep(.02)
        nft("delete", "table", "inet", "disruption")
        self.endpoint.sendto(b"recovered", source)
        packet,_=self.endpoint.recvfrom(65535)
        self.assertEqual(packet,b"recovered")
        self.endpoint.sendto(b"ack",source)
        out,err=self.process.communicate(timeout=4)
        self.assertEqual(self.process.returncode,0,(out,err))

    def test_shutdown_reaps_namespace_command(self):
        self.start("import os,socket,time; "
                   "s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); "
                   "s.bind(('127.0.0.1',2121)); "
                   "s.sendto(str(os.getpid()).encode(),('127.0.0.1',22121)); "
                   "time.sleep(60)")
        packet, _ = self.endpoint.recvfrom(65535)
        command_pid = int(packet)
        self.assertTrue(Path(f"/proc/{command_pid}").exists())
        probe = subprocess.run(
            ["nsenter", "-t", str(command_pid), "-U", "-n", "--preserve-credentials", "--",
             "ip", "-o", "link", "show"], capture_output=True, text=True, timeout=2)
        self.assertEqual(probe.returncode, 0, probe.stderr)
        self.assertIn("lo:", probe.stdout)
        self.assertEqual(len(probe.stdout.splitlines()), 1, probe.stdout)
        admin = subprocess.run(
            ["nsenter", "-t", str(command_pid), "-U", "-n", "--preserve-credentials", "--",
             "ip", "link", "add", "test0", "type", "dummy"],
            capture_output=True, text=True, timeout=2)
        self.assertEqual(admin.returncode, 0, admin.stderr)
        self.stop()
        self.assertFalse(Path(f"/proc/{command_pid}").exists())


if __name__ == "__main__":
    unittest.main()
