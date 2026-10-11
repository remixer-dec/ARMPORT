import importlib.util
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile

from armport.errors import InputError
from armport.io import write_json

spec = importlib.util.spec_from_file_location('sr_product_package_audit', Path(__file__).parents[1]/'tools/sr_product_package_audit.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


@unittest.skipUnless(shutil.which('gcc'), 'native compiler required')
class ProductPackageAuditTests(unittest.TestCase):
    def test_exact_package_bytes_sections_and_guard_accounting(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            product, baseline, emit = root/'product', root/'baseline', root/'emit'
            product.mkdir(); baseline.mkdir()
            source = root/'native.S'
            source.write_text('.text\n.global fixture\nfixture: ret\n.section .note.GNU-stack,"",%progbits\n')
            subprocess.run(['gcc', '-shared', '-nostdlib', str(source), '-o', str(root/'native.so')],
                           check=True, capture_output=True)
            for name in (*module.LIBRARIES, 'libsr_guest_support.so'):
                directory = emit/name/'functions'; directory.mkdir(parents=True)
                (directory/'owner.s').write_text('and x17, x12, #3\ncbz x17, done\nbrk #32800\n.word 0x1000\ndone:\n')
            for name in module.LIBRARIES:
                shutil.copyfile(root/'native.so', product/name)
                shutil.copyfile(root/'native.so', baseline/name)
            gate = root/'gate.json'
            write_json(gate, {'decision':'PASS', 'gate':'sr-b4-emission-determinism-size',
                             'declared_libraries':[*module.LIBRARIES, 'libsr_guest_support.so']})
            apk = root/'fixture.apk'
            with zipfile.ZipFile(apk, 'w') as archive:
                archive.writestr('lib/armeabi-v7a/libMBExpMobile.so',b'preserved original ARM32 payload')
                for name in module.LIBRARIES:
                    archive.write(product/name, 'lib/arm64-v8a/'+name)
            report = module.audit(apk, product, baseline, emit, gate)
            self.assertEqual([row['alignment_guard_emitted_bytes'] for row in report['libraries']], [16,32])
            self.assertTrue(all(row['delta_bytes']==0 for library in report['libraries'] for row in library['sections']))
            with (product/module.LIBRARIES[0]).open('ab') as stream:
                stream.write(b'changed')
            with self.assertRaisesRegex(InputError, 'packaged bytes differ'):
                module.audit(apk, product, baseline, emit, gate)
            write_json(gate, {'decision':'FAIL'})
            with self.assertRaisesRegex(InputError, 'construction gate'):
                module.audit(apk, product, baseline, emit, gate)


if __name__ == '__main__':
    unittest.main()
