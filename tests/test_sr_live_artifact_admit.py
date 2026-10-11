import hashlib
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from tools.sr_live_artifact_admit import verify_installed


class SrLiveArtifactAdmissionTests(unittest.TestCase):
    def test_installed_gate_checks_actual_bytes_size_and_abi(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); (root/'lib/arm64').mkdir(parents=True)
            apk = root/'base.apk'; apk.write_bytes(b'canonical apk bytes')
            libraries = {'libMBExpMobile.so': b'linked MB', 'libfmodex.so': b'linked FMOD'}
            for name, data in libraries.items():
                (root/'lib/arm64'/name).write_bytes(data)
            admission = dict(build_id='test', apk_bytes=apk.stat().st_size,
                             apk_sha256=hashlib.sha256(apk.read_bytes()).hexdigest(),
                             library_sha256={name: hashlib.sha256(data).hexdigest() for name, data in libraries.items()})
            class Shell:
                abi = 'arm64-v8a'
                def shell(self, script):
                    prefix = ('pidof() { return 1; }\npm() { printf "package:%s\\n" '+shlex.quote(str(apk))+'; }\n'
                              'dumpsys() { printf "primaryCpuAbi=%s\\n" '+shlex.quote(self.abi)+'; }\n')
                    return subprocess.run(['bash', '-c', prefix+script], capture_output=True, text=True).stdout
            client = Shell()
            self.assertEqual(verify_installed(client, admission)['decision'], 'INSTALLED_BYTES_VERIFIED')
            apk.write_bytes(b'wrong same-length!!')
            with self.assertRaisesRegex(ValueError, 'BOUNDARY_FAILED'):
                verify_installed(client, admission)
            apk.write_bytes(b'canonical apk bytes')
            for name in libraries:
                path = root/'lib/arm64'/name; path.write_bytes(b'wrong DSO')
                with self.assertRaisesRegex(ValueError, 'BOUNDARY_FAILED'):
                    verify_installed(client, admission)
                path.write_bytes(libraries[name])
            for changed in (dict(admission, apk_bytes=1),):
                with self.assertRaisesRegex(ValueError, 'BOUNDARY_FAILED'):
                    verify_installed(client, changed)
            client.abi = 'armeabi-v7a'
            with self.assertRaisesRegex(ValueError, 'BOUNDARY_FAILED'):
                verify_installed(client, admission)
