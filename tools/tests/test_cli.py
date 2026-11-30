import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CLI = Path(__file__).resolve().parents[1] / 'zzz_locator.py'


class CliTests(unittest.TestCase):
    def run_cli(self, *args, cwd=None):
        return subprocess.run([sys.executable, '-B', str(CLI), *map(str, args)], cwd=cwd,
                              text=True, capture_output=True, encoding='utf-8', errors='replace')

    def test_help_works_outside_repository(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = self.run_cli('analyze', '--help', cwd=tmp)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn('--dll', run.stdout)
        self.assertNotIn('--old-dll', run.stdout)
        self.assertNotIn('--dump', run.stdout)

    def test_reference_and_dump_inputs_are_not_accepted(self):
        for flag in ('--dump', '--old-dll', '--old-ffi', '--expected'):
            run = self.run_cli('analyze', '--dll', 'unused.dll', flag, 'unavailable')
            self.assertEqual(run.returncode, 2)
            self.assertIn('unrecognized arguments', run.stderr)
            self.assertNotIn('Traceback', run.stderr)

    def test_bad_pe_has_clear_error_without_traceback_or_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'invalid.dll'
            path.write_bytes(b'not a PE image')
            out = Path(tmp) / 'output'
            run = self.run_cli('analyze', '--dll', path, '--out', out)
            self.assertEqual(run.returncode, 2, run.stderr)
            self.assertNotIn('Traceback', run.stderr)
            self.assertFalse(out.exists())
            self.assertEqual(path.read_bytes(), b'not a PE image')

    def test_output_cannot_replace_input_even_with_unusual_dll_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'report.json'
            path.write_bytes(b'input must never be overwritten')
            run = self.run_cli('analyze', '--dll', path, '--out', tmp)
            self.assertEqual(run.returncode, 2)
            self.assertNotIn('Traceback', run.stderr)
            self.assertEqual(path.read_bytes(), b'input must never be overwritten')
            self.assertFalse((Path(tmp) / 'ffi.replace.rs').exists())

    def test_missing_input_has_clear_error(self):
        run = self.run_cli('analyze', '--dll', 'missing-locator-input.dll')
        self.assertEqual(run.returncode, 2)
        self.assertNotIn('Traceback', run.stderr)


if __name__ == '__main__':
    unittest.main()
