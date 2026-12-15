#!/usr/bin/env python3
"""Run a command in a rootless Linux network namespace with one UDP underlay.

Only datagrams between the fixed remote endpoint and namespace-local
127.0.0.1:2121 are forwarded. The command's FIPS peer endpoint is
127.0.0.1:22121. No host interfaces, routes or firewall rules are changed.
This forwards encrypted FIPS packets; it does not implement a Kide transport.
"""

import argparse
import errno
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys


def endpoint(value):
    host, port = value.rsplit(":", 1)
    socket.inet_aton(host)  # Deliberately IPv4, including Tailscale endpoints.
    return host, int(port)


def relay(left, right, process):
    # Kernel socket queues are bounded; userspace retains at most one packet.
    # A full queue drops a UDP packet rather than blocking shutdown/recovery.
    for sock in (left, right):
        sock.setblocking(False)
    stopped = False

    def stop(signum, frame):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    transient = {errno.EAGAIN, errno.EWOULDBLOCK, errno.ECONNREFUSED, errno.EPERM,
                 errno.ENOBUFS, errno.ENETUNREACH, errno.EHOSTUNREACH}
    try:
        while not stopped and process.poll() is None:
            ready, _, _ = select.select([left, right], [], [], 0.1)
            for source in ready:
                try:
                    packet = source.recv(65535)
                    (right if source is left else left).send(packet)
                except OSError as error:
                    if error.errno not in transient:
                        raise
        return process.returncode if process.returncode is not None else 0
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        left.close()
        right.close()


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--namespace":
        channel = socket.socket(fileno=int(sys.argv[2]))
        subprocess.run(["ip", "link", "set", "lo", "up"], check=True)
        local = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        local.bind(("127.0.0.1", 22121))
        local.connect(("127.0.0.1", 2121))
        print(f"namespace pid {os.getpid()}", flush=True)
        return relay(channel, local, subprocess.Popen(sys.argv[3:]))

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", required=True, type=endpoint)
    parser.add_argument("--remote", required=True, type=endpoint)
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("a namespace command is required after --")
    outer = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    outer.bind(args.bind)
    outer.connect(args.remote)  # The kernel refuses other source endpoints.
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    process = subprocess.Popen(
        ["unshare", "-Urn", sys.executable, str(Path(__file__).resolve()),
         "--namespace", str(child.fileno()), *command], pass_fds=[child.fileno()])
    child.close()
    return relay(outer, parent, process)


if __name__ == "__main__":
    sys.exit(main())
