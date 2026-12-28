#!/usr/bin/env python3
"""KIDE_FULL=1 python3 tools/test-fips-peer.py; uses the built Kide CLI."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import time
import unittest

SCRIPT = Path(__file__).with_name('fips-peer.py').resolve()
KIDE = Path('target/debug/kide').resolve()

@unittest.skipUnless(KIDE.is_file(), 'build kide-cli first')
@unittest.skipUnless(os.environ.get('KIDE_FULL') == '1', 'opt-in fixture integration')
class Peer(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = (Path(tmp.name)/'peer').resolve()

    def call(self, *args, check=True):
        result = subprocess.run([sys.executable,str(SCRIPT),'--root',str(self.root),
                                 '--kide',str(KIDE),*args],
                                capture_output=True,text=True,timeout=5)
        if check:
            self.assertEqual(result.returncode, 0, (result.stdout, result.stderr))
        return result

    def test_setup_is_private_and_refuses_reuse(self):
        result=self.call('init','--revision','test-revision')
        self.assertNotEqual(self.call('init','--revision','test-revision',check=False).returncode,0)
        self.assertEqual(self.root.stat().st_mode & 0o777,0o700)
        self.assertEqual((self.root/'fips.key').stat().st_mode & 0o777,0o600)
        self.assertNotIn((self.root/'fips.key').read_text().strip(),result.stdout)
        (self.root/'run.pid').write_text(str(os.getpid()))
        self.assertNotEqual(self.call('stop',check=False).returncode,0)
        self.assertTrue((self.root/'run.pid').exists())  # No signalling from PID metadata.
        self.assertNotEqual(self.call('start',check=False).returncode,0)

    def test_external_identity_configuration_and_safe_writes(self):
        self.call('init','--revision','test-revision')
        # A published format test key; the synthetic root daemon owns this
        # role in the real Mac run, rather than sharing a root private key.
        external='npub10elfcs4fr0l0r8af98jlmgdh9c8tcxjvz9qkw038js35mp4dma8qzvjptg'
        own=(self.root/'npub').read_text().strip()
        peer='npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6'
        self.call('configure','--self',external,'--external-fips','--grant',peer)
        config=(self.root/'.kide/config').read_text()
        self.assertIn(f'self = {own} {external}\n',config)
        self.assertIn('device = '+peer,config)
        self.assertFalse((self.root/'fips.yaml').exists())
        self.call('write','note.txt','--text','first')
        before=(self.root/'files/note.txt').stat().st_mtime_ns
        self.call('scan')
        self.call('write','note.txt','--text','other')
        self.assertGreater((self.root/'files/note.txt').stat().st_mtime_ns,before)
        self.call('scan')
        self.call('verify')
        self.assertNotEqual(self.call('write','../escape','--text','no',check=False).returncode,0)
        self.assertFalse((self.root/'escape').exists())

    def start_at_publication_barrier(self):
        self.call('init','--revision','test-revision')
        fake=self.root/'fake-kide'
        fake.write_text('#!'+sys.executable+'\n'+"""import os,signal,sys,time
from pathlib import Path
root=Path(sys.argv[2])
if sys.argv[3]=='run':
 with (root/'starts').open('a') as f: f.write(str(os.getpid())+'\\n')
 def stop(signum,frame):
  (root/'terminated').touch()
  (root/f'exited-{os.getpid()}').touch()
  sys.exit(0)
 signal.signal(signal.SIGTERM,stop)
 while not (root/'finish').exists(): time.sleep(.02)
 (root/f'exited-{os.getpid()}').touch()
""")
        fake.chmod(0o700)
        command=[sys.executable,str(SCRIPT),'--root',str(self.root),'--kide',str(fake)]
        wrapper=self.root/'barrier.py'
        wrapper.write_text("""import runpy,subprocess,sys,time
from pathlib import Path
root=Path(sys.argv[3])
original=subprocess.Popen
def blocked(*args,**kwargs):
 child=original(*args,**kwargs)
 if list(args[0])==[str(root/'fake-kide'),'-C',str(root),'run']:
  (root/'spawned').touch()
  while not (root/'publish').exists(): time.sleep(.01)
 return child
subprocess.Popen=blocked
sys.argv=[sys.argv[1],*sys.argv[2:]]
runpy.run_path(sys.argv[0],run_name='__main__')
""")
        first=subprocess.Popen([sys.executable,str(wrapper),*command[1:],'start'],
                               stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        def cleanup():
            (self.root/'publish').touch()
            subprocess.run([*command,'stop'],capture_output=True,timeout=6)
            if first.poll() is None: first.terminate()
            first.communicate(timeout=6)
            # Also release any fake children left by the old broken helper.
            (self.root/'finish').touch()
            until=time.monotonic()+2
            pids=(self.root/'starts').read_text().splitlines() if (self.root/'starts').exists() else []
            while not all((self.root/f'exited-{pid}').exists() for pid in pids):
                if time.monotonic()>=until: self.fail('fake child did not acknowledge cleanup')
                time.sleep(.01)
        self.addCleanup(cleanup)
        until=time.monotonic()+3
        while time.monotonic()<until and not ((self.root/'spawned').exists() and (self.root/'starts').exists()): time.sleep(.02)
        self.assertTrue((self.root/'spawned').exists())
        return command,first

    def test_competing_start_cannot_spawn_before_pid_publication(self):
        command,first=self.start_at_publication_barrier()
        second=subprocess.run([*command,'start'],capture_output=True,text=True,timeout=3)
        self.assertNotEqual(second.returncode,0,(second.stdout,second.stderr))
        self.assertEqual(len((self.root/'starts').read_text().splitlines()),1)
        (self.root/'publish').touch()
        until=time.monotonic()+3
        while not (self.root/'run.pid').exists() and time.monotonic()<until: time.sleep(.01)
        self.assertTrue((self.root/'run.pid').exists())
        # Stop must reach the supervisor, never trust this unrelated PID file.
        (self.root/'run.pid').write_text(str(os.getpid()))
        stopped=subprocess.run([*command,'stop'],capture_output=True,text=True,timeout=6)
        self.assertEqual(stopped.returncode,0,(stopped.stdout,stopped.stderr))
        first.communicate(timeout=5)
        self.assertEqual(first.returncode,0)
        self.assertFalse((self.root/'run.pid').exists())
        self.assertFalse((self.root/'run.intent').exists())
        self.assertTrue((self.root/'terminated').exists())
        configured=subprocess.run([*command,'configure'],capture_output=True,timeout=3)
        self.assertEqual(configured.returncode,0)  # Stop acknowledged lock release.

    def test_supervisor_signal_reaps_child_and_releases_lock(self):
        command,first=self.start_at_publication_barrier()
        (self.root/'publish').touch()
        until=time.monotonic()+3
        while not (self.root/'run.pid').exists() and time.monotonic()<until: time.sleep(.01)
        self.assertTrue((self.root/'run.pid').exists())
        first.terminate()
        first.communicate(timeout=5)
        self.assertEqual(first.returncode,0)
        self.assertTrue((self.root/'terminated').exists())
        self.assertFalse((self.root/'run.pid').exists())
        self.assertFalse((self.root/'run.intent').exists())
        configured=subprocess.run([*command,'configure'],capture_output=True,timeout=3)
        self.assertEqual(configured.returncode,0)

    def assert_crash_refuses(self, operation):
        command,first=self.start_at_publication_barrier()
        before=(self.root/'.kide/config').read_bytes()
        self.assertFalse((self.root/'run.pid').exists())
        first.kill()  # Abrupt death after child spawn, before PID publication.
        first.communicate(timeout=3)
        retry=subprocess.Popen([*command,operation],stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE,text=True)
        try:
            output=retry.communicate(timeout=1)
        except subprocess.TimeoutExpired:
            retry.terminate()
            retry.communicate(timeout=5)
            self.fail(operation+' did not fail closed after supervisor death')
        self.assertNotEqual(retry.returncode,0,output)
        self.assertEqual(len((self.root/'starts').read_text().splitlines()),1)
        self.assertEqual((self.root/'.kide/config').read_bytes(),before)
        self.assertNotEqual(self.call('stop',check=False).returncode,0)
        self.assertTrue((self.root/'run.intent').exists())

    def test_crashed_startup_prevents_duplicate_start(self):
        self.assert_crash_refuses('start')

    def test_crashed_startup_prevents_configuration_changes(self):
        self.assert_crash_refuses('configure')

    def test_configuration_cannot_change_during_startup(self):
        command,_=self.start_at_publication_barrier()
        before=(self.root/'.kide/config').read_bytes()
        configure=subprocess.run([*command,'configure'],capture_output=True,text=True,timeout=3)
        self.assertNotEqual(configure.returncode,0,(configure.stdout,configure.stderr))
        self.assertEqual((self.root/'.kide/config').read_bytes(),before)

if __name__=='__main__': unittest.main()
