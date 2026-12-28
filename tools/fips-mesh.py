#!/usr/bin/env python3
"""Opt-in Linux FIPS acceptance fixture; run inside unshare -Urn.

Only synthetic folders and keys are created. No host interfaces or services
are changed. Supply absolute paths to built kide, fips and nft binaries.
"""

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import struct
import sys
import time


def run(*args, check=True, **kwargs):
    return subprocess.run(args, check=check, text=True, capture_output=True,
                          timeout=45, **kwargs)


def wait_for(predicate, description, seconds=90):
    began = time.monotonic()
    end = began + seconds
    while time.monotonic() < end:
        if predicate():
            print(f"PASS {description} ({time.monotonic() - began:.2f}s)", flush=True)
            return
        time.sleep(0.25)
    raise RuntimeError(f"timed out: {description}")


def address(npub):
    # Decode the payload of the npub printed by kide init (checksum excluded).
    alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
    bits = "".join(f"{alphabet.index(c):05b}" for c in npub[5:-6])
    key = bytes(int(bits[i:i + 8], 2) for i in range(0, 256, 8))
    return str(ipaddress.IPv6Address(b"\xfd" + hashlib.sha256(key).digest()[:15]))


class Peer:
    def __init__(self, lab, name, number):
        self.lab, self.name, self.number = lab, name, number
        self.dir = lab.root / name
        self.dir.mkdir()
        self.net = subprocess.Popen(["unshare", "-n", "sleep", "infinity"])
        lab.processes.append(self.net)
        # Wait until unshare has actually entered its new namespace.
        parent_net = os.readlink("/proc/self/ns/net")
        wait_for(lambda: os.readlink(f"/proc/{self.net.pid}/ns/net") != parent_net,
                 f"{name} namespace", 5)
        self.prefix = ["nsenter", "-t", str(self.net.pid), "-n", "--"]
        run("ip", "link", "add", f"v{name}", "type", "veth", "peer", "name", f"p{name}")
        run("ip", "link", "set", f"p{name}", "netns", str(self.net.pid))
        run("ip", "link", "set", f"v{name}", "master", "mesh-lab")
        run("ip", "link", "set", f"v{name}", "up")
        self.cmd("ip", "link", "set", f"p{name}", "name", "eth0")
        self.cmd("ip", "link", "set", "lo", "up")
        self.cmd("ip", "addr", "add", f"10.77.0.{number}/24", "dev", "eth0")
        self.cmd("ip", "link", "set", "eth0", "up")
        self.key = self.init(self.dir)
        # The machine's FIPS node has a key of its own, as any host's does.
        node = self.dir / "node"
        self.node = self.init(node)
        self.ip = address(self.node)
        # FIPS accepts a hex secret in its persistent key file. Never print it.
        secret = (node / ".kide/device.key").read_bytes().hex()
        keyfile = self.dir / "fips.key"
        keyfile.touch(mode=0o600)
        keyfile.write_text(secret + "\n")
        self.fips = self.server = None

    def init(self, folder):
        folder.mkdir(exist_ok=True)
        out = self.cmd(self.lab.kide, "-C", folder, "init").stdout
        return next(line[4:] for line in out.splitlines() if line.startswith("key "))

    def cmd(self, *args, **kwargs):
        return run(*self.prefix, *map(str, args), **kwargs)

    def kide(self, *args, **kwargs):
        return self.cmd(self.lab.kide, "-C", self.dir, *args, **kwargs)

    def start(self, label, args):
        log = open(self.dir / f"{label}.log", "a")
        p = subprocess.Popen(self.prefix + list(map(str, args)), stdout=log, stderr=log,
                             env={**os.environ, "KIDE_LOG": "1"})
        log.close()
        self.lab.processes.append(p)
        return p

    def configure(self, peers, admitted):
        # The state/config paths are outside the synced folder.
        (self.dir / ".kide/config").write_text(
            f"folder = {self.dir / 'files'}\ntransport = fips\nself = {self.key} {self.node}\n"
            "scan_interval = 1\npull_interval = 1\n" +
            "".join(f"device = {p.key} {p.node}\n" for p in admitted))
        (self.dir / "files").mkdir()
        (self.dir / "fips.yaml").write_text(
            "node:\n  identity:\n    persistent: true\n"
            "  control:\n    enabled: false\n  native_api:\n    enabled: false\n"
            "tun:\n  enabled: true\n  name: fips0\ndns:\n  enabled: false\n"
            "transports:\n  udp:\n    bind_addr: '0.0.0.0:2121'\npeers:\n" +
            "".join(f"  - npub: {p.node}\n    addresses:\n"
                    f"      - transport: udp\n        addr: '10.77.0.{p.number}:2121'\n"
                    "    connect_policy: auto_connect\n" for p in peers))

    def start_fips(self):
        self.fips = self.start("fips", [self.lab.fips, "-c", self.dir / "fips.yaml"])
        self.ready()
        rules = (f'table inet kide {{ chain input {{ type filter hook input priority filter; '
                 f'policy accept; ip6 daddr {self.ip} iifname != "fips0" counter drop; }}\n}}\n')
        self.cmd(self.lab.nft, "-f", "-", input=rules)

    def ready(self):
        wait_for(lambda: self.cmd("ip", "-6", "addr", "show").stdout.find(self.ip) >= 0,
                 f"{self.name} FIPS address matches Kide", 20)

    def write(self, name, data):
        path = self.dir / "files" / name
        path.write_bytes(data)
        self.lab.writes += 1
        stamp = 1_600_000_000 + self.lab.writes
        os.utime(path, (stamp, stamp))

    def head(self):
        return (self.dir / ".kide/HEAD").read_text()


def stop(p):
    if p is not None and p.poll() is None:
        p.terminate()
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()
            p.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("kide", "fips", "nft", "output"):
        parser.add_argument(f"--{arg}", required=True, type=Path)
    lab = parser.parse_args()
    lab.kide, lab.fips, lab.nft = map(lambda p: str(p.resolve()), (lab.kide, lab.fips, lab.nft))
    lab.root = lab.output.resolve()
    lab.root.mkdir(mode=0o700)  # Refuse reuse, including existing private keys.
    lab.processes = []
    lab.writes = 0
    try:
        run("ip", "link", "add", "mesh-lab", "type", "bridge")
        run("ip", "link", "set", "mesh-lab", "up")
        a, b, c = [Peer(lab, name, i) for i, name in enumerate("abc", 1)]
        a.configure([b, c], [b])
        b.configure([a], [a])
        c.configure([a], [a])
        for p in (a, b, c):
            p.start_fips()
        a.write("prose.txt", b"one\ntwo\nthree\nfour\nfive\n")
        a.write("binary.bin", b"\x00base")
        a.write("move.txt", b"move me\n")
        a.kide("scan")
        def pull(dst, src):
            server = src.start("serve", [lab.kide, "-C", src.dir, "serve"])
            try:
                time.sleep(0.1)
                assert server.poll() is None, f"{src.name} server exited; see serve.log"
                dst.last_pull = dst.kide("pull", src.key, check=False)
                return dst.last_pull.returncode == 0
            finally:
                stop(server)

        wait_for(lambda: pull(b, a), "A to B over FIPS")
        b.write("from-b.txt", b"B to A\n")
        b.kide("scan")
        wait_for(lambda: pull(a, b), "B to A over FIPS")
        wait_for(lambda: pull(b, a) and a.head() == b.head(), "initial equal roots")
        a.server = a.start("serve", [lab.kide, "-C", a.dir, "serve"])
        time.sleep(0.1)
        denied = c.kide("pull", a.key, check=False)
        assert denied.returncode != 0 and not list((c.dir / "files").iterdir()), denied
        assert f"refused a connection from [{c.ip}]" in (a.dir / "serve.log").read_text()
        print("PASS unconfigured FIPS peer cannot pull folder", flush=True)
        # Another program on B's machine: B's FIPS address, but its own key.
        other = b.dir / "other"
        key = b.init(other)
        (other / ".kide/config").write_text(
            f"transport = fips\nself = {key} {b.node}\ndevice = {a.key} {a.node}\n")
        denied = b.cmd(lab.kide, "-C", other, "pull", check=False)
        assert denied.returncode != 0 and not (other / "prose.txt").exists(), denied
        assert "a key this server does not admit" in (a.dir / "serve.log").read_text()
        print("PASS another program at an admitted address is not served", flush=True)
        (other / "false.txt").write_bytes(b"not from B\n")
        b.cmd(lab.kide, "-C", other, "scan")
        impostor = b.start("impostor", [lab.kide, "-C", other, "serve"])
        time.sleep(0.1)
        assert impostor.poll() is None, "impostor exited; see impostor.log"
        before = a.head()
        stop(a.server)  # a.kide needs the folder lock
        denied = a.kide("pull", b.key, check=False)
        stop(impostor)
        assert denied.returncode != 0 and "did not prove the key" in denied.stderr, denied
        assert a.head() == before and not (a.dir / "files/false.txt").exists()
        print("PASS another program listening at a device's address is not believed", flush=True)
        a.server = a.start("serve", [lab.kide, "-C", a.dir, "serve"])
        time.sleep(0.1)
        # A forged admitted source arriving outside the FIPS interface must
        # hit the host rule before Kide can mistake it for B.
        for p in (a, c):
            p.cmd("ip", "-6", "addr", "add", f"2001:db8:77::{p.number}/64",
                  "dev", "eth0", "nodad")
        c.cmd("ip", "-6", "addr", "add", f"{b.ip}/128", "dev", "eth0", "nodad")
        c.cmd("ip", "-6", "route", "add", f"{a.ip}/128", "via", "2001:db8:77::1")
        c.cmd(sys.executable, "-c",
              "import socket,sys; s=socket.socket(socket.AF_INET6); s.settimeout(2); "
              "s.bind((sys.argv[1],0)); s.connect((sys.argv[2],7839))",
              b.ip, a.ip, check=False)
        rules = json.loads(a.cmd(lab.nft, "-j", "list", "table", "inet", "kide").stdout)
        counters = [expr["counter"]["packets"] for entry in rules["nftables"]
                    for expr in entry.get("rule", {}).get("expr", []) if "counter" in expr]
        assert sum(counters) > 0, rules
        print("PASS forged admitted source dropped on underlay interface", flush=True)
        stop(a.server)

        # Inject storage faults in this disposable fixture only. Pack records
        # are id[32], little-endian length[4], bytes (store/pack/disk.rs).
        marker = b"\x00FIPS fixture object unavailable then restored\n"
        a.write("object.bin", marker)
        a.kide("scan")
        objects = a.dir / ".kide/objects"
        saved = {p.name: p.read_bytes() for p in objects.iterdir() if p.is_file()}
        target = None
        for name, data in saved.items():
            if not name.endswith(".seg"):
                continue
            offset = 0
            while offset < len(data):
                size = struct.unpack_from("<I", data, offset + 32)[0]
                end = offset + 36 + (0 if size == 0xffffffff else size)
                if marker in data[offset + 36:end]:
                    target = (name, offset, data[offset:offset + 32])
                offset = end
        assert target is not None, "fixture object missing from pack"
        name, _, object_id = target
        before = b.head()
        for fault in ("corrupt", "missing"):
            if fault == "corrupt":
                data = bytearray(saved[name])
                data[data.index(marker)] ^= 1
                (objects / name).write_bytes(data)
            else:
                newest = max(n for n in saved if n.endswith(".seg"))
                seg = int(newest[:-4])
                end = len(saved[newest])
                with (objects / newest).open("ab") as f:
                    f.write(object_id + struct.pack("<I", 0xffffffff))
                with (objects / "index").open("ab") as f:
                    f.write(object_id + struct.pack("<IQI", seg, end, 0xffffffff))
                (objects / "synced").write_bytes(struct.pack("<IQ", seg, end + 36))
            assert not pull(b, a), f"{fault} object must fail the pull"
            assert object_id.hex() in b.last_pull.stderr, b.last_pull.stderr
            (lab.root / f"{fault}-pull.txt").write_text(b.last_pull.stderr)
            assert b.head() == before and not (b.dir / "files/object.bin").exists()
            assert (b.dir / "files/move.txt").read_bytes() == b"move me\n"
            print(f"PASS {fault} object leaves receiver HEAD and files intact", flush=True)
            for p in objects.iterdir():
                if p.is_file():
                    p.unlink()
            for filename, data in saved.items():
                (objects / filename).write_bytes(data)
        wait_for(lambda: pull(b, a) and a.head() == b.head(), "repair restores normal sync")

        # Stop Kide servers and break B's carrier route, leaving both folders editable.
        stop(a.server)
        stop(b.server)
        b.cmd("ip", "link", "set", "eth0", "down")
        a.write("prose.txt", b"ONE\ntwo\nthree\nfour\nfive\n")
        b.write("prose.txt", b"one\ntwo\nthree\nfour\nFIVE\n")
        a.write("binary.bin", b"\x00left")
        b.write("binary.bin", b"\x00right")
        a.kide("move", "move.txt", "moved.txt")
        b.write("move.txt", b"edited while offline\n")
        b.kide("scan")
        b.cmd("ip", "link", "set", "eth0", "up")
        # Restart FIPS itself, retaining B's key and folder.
        stop(b.fips)
        b.fips = b.start("fips", [lab.fips, "-c", b.dir / "fips.yaml"])
        b.ready()
        a.server = a.start("run", [lab.kide, "-C", a.dir, "run"])
        b.server = b.start("run", [lab.kide, "-C", b.dir, "run"])
        wait_for(lambda: a.head() == b.head() and
                 (a.dir / "files/prose.txt").read_bytes() == b"ONE\ntwo\nthree\nfour\nFIVE\n",
                 "offline prose, binary and move convergence after peer restart", 120)
        for p in (a, b):
            files = [f.read_bytes() for f in (p.dir / "files").iterdir() if f.is_file()]
            assert b"\x00left" in files and b"\x00right" in files, files
            assert b"edited while offline\n" in files, files
        print("PASS binary conflict and edited move content preserved", flush=True)
        b.cmd("ip", "link", "set", "eth0", "down")
        a.write("disrupted.txt", b"written during route disruption\n")
        time.sleep(35)  # Longer than Kide's 30-second socket deadline.
        assert not (b.dir / "files/disrupted.txt").exists()
        b.cmd("ip", "link", "set", "eth0", "up")
        wait_for(lambda: (b.dir / "files/disrupted.txt").exists() and a.head() == b.head(),
                 "daemon recovers route disruption", 120)
        for p in (a, b):
            stop(p.server)
            p.kide("verify")
        print(f"PASS verified equal roots {a.head().strip()}; evidence: {lab.root}", flush=True)
    finally:
        for p in reversed(lab.processes):
            stop(p)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as e:
        print(e.stderr, file=sys.stderr)
        raise
