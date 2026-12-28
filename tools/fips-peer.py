#!/usr/bin/env python3
"""Non-root commands for disposable Linux/macOS FIPS acceptance folders.

Private fixture state stays outside files/. Start supervises its child in the
foreground under a lifecycle lock; stop uses a local socket, never a saved PID.
"""

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import signal
import select
import socket
import subprocess
import sys
import time


def address(npub):
    alphabet = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
    if len(npub) != 63 or not npub.startswith('npub1'):
        raise ValueError('expected npub')
    bits = ''.join(f'{alphabet.index(c):05b}' for c in npub[5:-6])
    key = bytes(int(bits[i:i+8], 2) for i in range(0, 256, 8))
    return str(ipaddress.IPv6Address(b'\xfd' + hashlib.sha256(key).digest()[:15]))


class Busy(RuntimeError):
    pass


@contextmanager
def lifecycle(root):
    with (root/'lifecycle.lock').open('a') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise Busy('fixture lifecycle busy') from error
        yield


def control(root, request, timeout=6):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(timeout)
        channel.connect(str(root/'control.sock'))
        channel.sendall(request.encode()+b'\n')
        return channel.recv(128).decode().strip()


def supervise(root, daemon):
    endpoint=root/'control.sock'
    endpoint.unlink(missing_ok=True)  # Lifecycle lock excludes another owner.
    server=socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    process=pending=None
    stopped=False
    def stop(signum, frame):
        nonlocal stopped
        stopped=True
    previous=[signal.signal(sig,stop) for sig in (signal.SIGINT,signal.SIGTERM)]
    try:
        # Publish before spawning: abrupt supervisor death must leave the
        # fixture closed to start/configure even without a child PID.
        with (root/'run.intent').open('x') as intent:
            intent.write('Owned child may exist; inspect before reuse.\n')
            intent.flush()
            os.fsync(intent.fileno())
        server.bind(str(endpoint))
        endpoint.chmod(0o600)
        server.listen(4)
        with (root/'run.log').open('a') as log:
            process=subprocess.Popen(daemon,stdout=log,stderr=log,
                                     env={**os.environ,'KIDE_LOG':'1'})
        (root/'run.pid').write_text(str(process.pid)+'\n')  # Observation only.
        time.sleep(.2)
        if process.poll() is not None:
            raise RuntimeError('Kide exited; see fixture run.log')
        print(f'Kide pid {process.pid}; supervisor {os.getpid()}',flush=True)
        while not stopped and process.poll() is None:
            if not select.select([server],[],[],.1)[0]:
                continue
            channel,_=server.accept()
            channel.settimeout(.2)
            try:
                request=channel.recv(64)
                if request==b'stop\n':
                    pending=channel
                    break
                channel.sendall(str(process.pid).encode() if request==b'status\n' else b'error')
            except (TimeoutError,ConnectionError):
                pass
            if channel is not pending:
                channel.close()
    finally:
        if process is not None and process.poll() is None:
            # This is our unreaped child, so its PID cannot be reused between
            # checking it and signalling. No other thread/handler reaps it.
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        server.close()
        endpoint.unlink(missing_ok=True)
        (root/'run.pid').unlink(missing_ok=True)
        (root/'run.intent').unlink(missing_ok=True)
        for sig,handler in zip((signal.SIGINT,signal.SIGTERM),previous):
            signal.signal(sig,handler)
    return pending


def stop_supervisor(root):
    until=time.monotonic()+6
    while True:
        try:
            if control(root,'stop',max(.1,until-time.monotonic()))!='stopped':
                raise RuntimeError('supervisor did not acknowledge cleanup')
            return
        except (FileNotFoundError,ConnectionRefusedError):
            try:
                with lifecycle(root):
                    if any((root/name).exists() for name in ('run.intent','run.pid')):
                        raise RuntimeError('no supervisor; inspect retained startup/PID metadata before reuse')
                    return
            except Busy:
                if time.monotonic()>=until:
                    raise RuntimeError('supervisor did not become reachable')
                time.sleep(.05)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--kide', required=True, type=Path)
    commands = parser.add_subparsers(dest='operation', required=True)
    init = commands.add_parser('init')
    init.add_argument('--revision', required=True)
    configure = commands.add_parser('configure')
    configure.add_argument('--self', dest='identity')
    configure.add_argument('--external-fips', action='store_true')
    configure.add_argument('--peer', action='append', default=[], metavar='NPUB@IP:PORT')
    configure.add_argument('--grant', action='append', default=[], metavar='NPUB')
    write = commands.add_parser('write')
    write.add_argument('name')
    data = write.add_mutually_exclusive_group(required=True)
    data.add_argument('--text')
    data.add_argument('--hex')
    commands.add_parser('start')
    commands.add_parser('stop')
    commands.add_parser('status')
    commands.add_parser('scan')
    commands.add_parser('verify')
    args = parser.parse_args()
    root, kide = args.root.resolve(), args.kide.resolve()
    if '\n' in str(root):
        raise ValueError('newline in fixture path')

    if args.operation=='init':
        root.mkdir(mode=0o700)
    if args.operation in ('init','configure','start'):
        with lifecycle(root):
            if any((root/name).exists() for name in ('run.intent','run.pid')):
                raise RuntimeError('retained startup/PID metadata; inspect the fixture before reuse')
            pending=execute(args,root,kide)
        # Acknowledge only after owned-child cleanup and lock release.
        if pending is not None:
            with pending:
                pending.sendall(b'stopped\n')
    else:
        execute(args,root,kide)


def execute(args,root,kide):
    def cli(*command):
        return subprocess.run([str(kide), '-C', str(root), *command], check=True,
                              capture_output=True, text=True, timeout=40)

    daemon = [str(kide), '-C', str(root), 'run']

    if args.operation == 'init':
        output = cli('init').stdout
        npub = next(line[4:] for line in output.splitlines() if line.startswith('key '))
        (root/'npub').write_text(npub+'\n')
        with (root/'fips.key').open('x') as stream:
            os.chmod(stream.name, 0o600)
            stream.write((root/'.kide/device.key').read_bytes().hex()+'\n')
        receipt = {'kide_revision':args.revision, 'npub':npub,
                   'binary_sha256':hashlib.sha256(kide.read_bytes()).hexdigest()}
        (root/'receipt.json').write_text(json.dumps(receipt, indent=2)+'\n')
        print(json.dumps({**receipt, 'address':address(npub)}))
    elif args.operation == 'configure':
        identity = args.identity or (root/'npub').read_text().strip()
        own = (root/'npub').read_text().strip()
        own_address = address(identity)
        # DEVICE, or DEVICE:NODE where the device's FIPS node has its own key.
        grants = [grant.split(':') for grant in args.grant]
        for key in (key for grant in grants for key in grant):
            address(key)
        peers = []
        for peer in args.peer:
            key, endpoint = peer.split('@')
            address(key)
            host, port = endpoint.rsplit(':', 1)
            ipaddress.IPv4Address(host)
            if not 0 < int(port) < 65536:
                raise ValueError('invalid UDP port')
            peers.append((key, f'{host}:{int(port)}'))
        if (root/'files').is_symlink():
            raise ValueError('synthetic files directory must not be a symlink')
        (root/'files').mkdir(exist_ok=True)
        (root/'.kide/config').write_text(
            f'folder = {root / "files"}\ntransport = fips\nself = {own}{"" if identity == own else " " + identity}\n'
            'scan_interval = 1\npull_interval = 1\n' +
            ''.join(f'device = {" ".join(grant)}\n' for grant in grants))
        if not args.external_fips:
            (root/'fips.yaml').write_text(
                'node:\n  identity:\n    persistent: true\n'
                '  control:\n    enabled: false\n  native_api:\n    enabled: false\n'
                'tun:\n  enabled: true\n  name: fips0\ndns:\n  enabled: false\n'
                "transports:\n  udp:\n    bind_addr: '0.0.0.0:2121'\npeers:\n" +
                ''.join(f'  - npub: {key}\n    addresses:\n'
                        f"      - transport: udp\n        addr: '{endpoint}'\n"
                        '    connect_policy: auto_connect\n' for key, endpoint in peers))
        (root/'address').write_text(own_address+'\n')
        (root/'guard.nft').write_text(
            'table inet kide { chain input { type filter hook input priority filter; '
            f'policy accept; ip6 daddr {own_address} iifname != "fips0" counter drop; }}\n}}\n')
        cli('verify')  # Kide validates self/grants, including npub checksums.
        print(f'configured {identity} {own_address}')
    elif args.operation == 'write':
        files = root/'files'
        path = (files/args.name).resolve()
        if path == files or not path.is_relative_to(files):
            raise ValueError('write must stay within the synthetic files directory')
        before = path.stat().st_mtime_ns if path.exists() else 0
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(args.text.encode() if args.text is not None else bytes.fromhex(args.hex))
        # Avoid unchanged/racy mtimes, including after pulling a remote file.
        stamp = max(before+1_000_000_000, 1_600_000_000_000_000_000)
        os.utime(path, ns=(stamp, stamp))
    elif args.operation in ('scan', 'verify'):
        print(cli(args.operation).stdout, end='')
    elif args.operation == 'start':
        return supervise(root,daemon)
    elif args.operation == 'stop':
        stop_supervisor(root)
    elif args.operation == 'status':
        files = {str(p.relative_to(root/'files')):hashlib.sha256(p.read_bytes()).hexdigest()
                 for p in (root/'files').rglob('*') if p.is_file() and not p.is_symlink()}
        try:
            pid=int(control(root,'status',1))
        except (FileNotFoundError,ConnectionRefusedError):
            pid=None
        print(json.dumps({'head':(root/'.kide/HEAD').read_text().strip(),
                          'pid':pid, 'files':files}, sort_keys=True))


if __name__ == '__main__':
    try:
        main()
    except subprocess.CalledProcessError as error:
        print(error.stderr, file=sys.stderr, end='')
        sys.exit(error.returncode)
