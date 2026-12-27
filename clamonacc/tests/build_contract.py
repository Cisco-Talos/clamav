"""Rootless source, Cargo artifact, and sbin installation contracts."""
import argparse
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

PARSER = argparse.ArgumentParser()
PARSER.add_argument('--source', type=Path, default=Path(__file__).resolve().parents[2])
PARSER.add_argument('--binary', type=Path)
PARSER.add_argument('--cargo-binary', type=Path)
PARSER.add_argument('--install-script', type=Path)
ARGS = PARSER.parse_args()
ROOT = ARGS.source


def rust_code(text):
    """Discard Rust comments and literals before checking boundary tokens."""
    tokens = []
    i = 0
    while i < len(text):
        if text.startswith('//', i):
            end = text.find('\n', i)
            i = len(text) if end == -1 else end
        elif text.startswith('/*', i):
            depth = 1
            i += 2
            while depth and i < len(text):
                if text.startswith('/*', i):
                    depth += 1
                    i += 2
                elif text.startswith('*/', i):
                    depth -= 1
                    i += 2
                else:
                    i += 1
        else:
            raw = re.match(r'(?:br|cr|r)(#*)"', text[i:])
            literal = re.match(r'''(?:b|c)?"(?:\\.|[^"\\])*"|'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.)|[^'\\\n])' ''',
                               text[i:], re.DOTALL | re.VERBOSE)
            if raw:
                end_marker = '"' + raw.group(1)
                end = text.find(end_marker, i + raw.end())
                i = len(text) if end == -1 else end + len(end_marker)
            elif literal:
                i += literal.end()
            else:
                token = re.match(r'\w+|[^\s]', text[i:])
                if token:
                    tokens.append(token.group())
                    i += token.end()
                else:
                    i += 1
    return ' '.join(tokens)


class BuildContract(unittest.TestCase):
    def test_unsafe_boundary(self):
        # Comments (including nested ones), strings, raw strings and chars
        # must not turn documentation into executable-unsafe findings.
        harmless = '''// unsafe { }
        /* outer /* unsafe fn nested() {} */ #[allow(unsafe_code)] */
        let a = "unsafe { }"; let b = br##"#[allow(unsafe_code)]"##;
        let c = 'u'; let d = '\\''; fn borrow<'a>(s: &'a str) {}
        #![deny(unsafe_code)]
        '''
        unsafe = r'\bunsafe\b|\b(?:allow|expect)\s*\([^)]*\bunsafe_code\b'
        self.assertNotRegex(rust_code(harmless), unsafe)
        for forbidden in ('unsafe { call() }', 'unsafe fn call() {}',
                          '#![allow(unused, unsafe_code)]', '#[expect(unsafe_code)]',
                          '#[cfg_attr(test, allow(unsafe_code))]'):
            self.assertRegex(rust_code(forbidden), unsafe)
        violations = []
        crate = ROOT / 'clamonacc'
        paths = list((crate / 'src').rglob('*.rs')) + list((crate / 'tests').rglob('*.rs'))
        for path in sorted(paths):
            relative = path.relative_to(crate)
            if relative.parts[:2] == ('src', 'fanotify'):
                continue
            if re.search(unsafe, rust_code(path.read_text())):
                violations.append(str(relative))
        self.assertEqual(violations, [], 'unsafe code/allow outside fanotify boundary')

    def test_cargo_executable_wiring(self):
        wiring = (ROOT / 'clamonacc/CMakeLists.txt').read_text()
        self.assertIn('add_rust_executable(', wiring, 'clamonacc still builds the C executable')
        self.assertNotIn('target_sources(', wiring)
        self.assertIn('CMAKE_INSTALL_SBINDIR', wiring)
        # build.rs reads CONFDIR from this variable: clamonacc.conf and clamd.conf
        # default to the directory CMake installs the samples in.
        self.assertIn('"CLAMAV_CONFDIR=${CONFDIR}"', wiring)
        self.assertIn('DEPENDS "${CMAKE_SOURCE_DIR}/common/optparser.c"', wiring)
        helper = (ROOT / 'cmake/FindRust.cmake').read_text().split('function(add_rust_executable)', 1)[1].split('endfunction()', 1)[0]
        self.assertRegex(helper, r'add_executable\([^\n]*IMPORTED', 'TARGET_FILE needs an executable target')
        self.assertIn('--locked', helper)
        self.assertIn('--bin', helper)
        self.assertIn('Cargo.lock', helper)
        self.assertIn('Cargo.toml', helper)
        self.assertIn('VERBATIM', helper)
        self.assertIn('${ARGS_DEPENDS}', helper)

    def test_existing_consumers_and_scope(self):
        root = (ROOT / 'CMakeLists.txt').read_text()
        self.assertIn('if(C_LINUX AND ENABLE_CLAMONACC)', root)
        self.assertIn('find_package(CURL REQUIRED)', root)
        tests = (ROOT / 'unit_tests/CMakeLists.txt').read_text()
        self.assertIn('set(CLAMONACC          $<TARGET_FILE:clamonacc>)', tests)
        self.assertIn('CLAMONACC=${CLAMONACC}', tests)
        self.assertIn('NAME clamonacc_build_contract', tests)
        self.assertIn('NAME clamonacc_rust', tests)
        self.assertRegex((ROOT / 'Cargo.toml').read_text(), r'resolver\s*=\s*"2"')
        # clamonacc.conf.sample installs exactly like clamd.conf.sample, and its
        # man page like clamd.conf.5, both only where the scanner is built.
        etc = (ROOT / 'etc/CMakeLists.txt').read_text()
        self.assertIn('if(C_LINUX AND ENABLE_CLAMONACC)', etc)
        self.assertIn('${CMAKE_CURRENT_SOURCE_DIR}/clamonacc.conf.sample', etc)
        docs = (ROOT / 'docs/CMakeLists.txt').read_text()
        self.assertIn('configure_file(man/clamonacc.conf.5.in', docs)
        self.assertIn('${CMAKE_CURRENT_BINARY_DIR}/man/clamonacc.conf.5', docs)
        self.assertEqual((ROOT / 'etc/clamonacc.conf.sample').read_text().count('\nExample\n'), 1)
        self.assertNotRegex((ROOT / 'etc/clamd.conf.sample').read_text(), r'(?m)^#?OnAccess')

    def test_documented_architecture(self):
        manual = (ROOT / 'docs/man/clamonacc.8.in').read_text()
        config = (ROOT / 'docs/man/clamonacc.conf.5.in').read_text()
        onaccess = config[config.index('\\fBOnAccessIncludePath'):config.index('\\fBLocalSocket STRING')]
        for text in (manual, onaccess):
            for phrase in ('5.9', 'fanotify', 'exec-only', 'FAN_OPEN_EXEC_PERM', 'Unix', 'FAN_CLASS_CONTENT', 'FAN_REPORT_DFID_NAME'):
                self.assertIn(phrase, text)
            # The DDD capacity is read from the inotify sysctl; naming it is not
            # a claim that inotify is used.
            self.assertNotRegex(text.replace('fs.inotify.max_user_watches', ''),
                                r'(?i)\binotify\b|\bcurl\b|>= 3\.8')
        self.assertIn('regular expression', onaccess)
        self.assertIn('every exchange with clamd', onaccess)
        self.assertIn('--foreground', manual)
        self.assertNotIn('Reload the signature databases', manual)
        # SIGHUP may be named only as ignored: clamonacc reloads nothing on it.
        self.assertNotRegex(manual, r'(?i)SIGHUP[^.]*\b(reload|re-read|reopen)')
        for text in (manual, onaccess):
            self.assertNotRegex(text, r'(?i)unresolved|requires? (a design )?resolution')
        names = set(re.findall(r'\\fB(OnAccess\w+) ', onaccess))
        c_names = set()
        for path in (ROOT / 'clamonacc').rglob('*.c'):
            c_names.update(re.findall(r'optget\([^,]+,\s*"(OnAccess\w+)"', path.read_text()))
        self.assertEqual(names, c_names, 'document exactly the existing C OnAccess option names')

    @unittest.skipUnless(ARGS.binary, 'artifact checks run from CTest after build')
    def test_cargo_artifact_and_rootless_modes(self):
        binary = ARGS.binary.resolve(strict=True)
        self.assertEqual(hashlib.sha256(binary.read_bytes()).digest(),
                         hashlib.sha256(ARGS.cargo_binary.read_bytes()).digest())
        # --help parses configuration before dispatch. --version does not: it
        # needs neither privileges nor a readable configuration, and prints the
        # client's own line when it has no clamd to ask.
        # Artifact smoke must supply isolated files, independent of the host:
        # clamonacc.conf names clamd.conf with ClamdConfig.
        with tempfile.TemporaryDirectory(prefix='clamonacc-modes-') as temporary:
            clamd = Path(temporary) / 'clamd.conf'
            clamd.write_text('')
            config = Path(temporary) / 'clamonacc.conf'
            config.write_text(f'ClamdConfig {clamd}\n')
            result = subprocess.run([str(binary), '-c', str(config), '--help'],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('clamonacc [options]', result.stdout)
            self.assertEqual(result.stderr, '')
            result = subprocess.run([str(binary), '-c', str(config.parent / 'missing'), '--help'],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(result.stdout, '')
            self.assertIn("can't parse clamonacc configuration file", result.stderr)
            for flag in ('--version', '-V'):
                result = subprocess.run([str(binary), '-c', str(config.parent / 'missing'), flag],
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout.startswith('ClamAV '), result.stdout)
                self.assertEqual(result.stderr, '')
            # The clamd.conf that ClamdConfig names has to be readable as well.
            config.write_text(f'ClamdConfig {clamd.parent / "absent" / "clamd.conf"}\n')
            result = subprocess.run([str(binary), '-c', str(config), '--help'],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertEqual(result.stdout, '')
            self.assertIn("can't parse clamd configuration file", result.stderr)
            result = subprocess.run([str(binary), '-c', str(config), '--version'],
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(result.stdout.startswith('ClamAV '), result.stdout)
        with tempfile.TemporaryDirectory(prefix='clamonacc-install-') as temporary:
            env = dict(os.environ, DESTDIR=temporary)
            result = subprocess.run(['cmake', '-DCMAKE_INSTALL_PREFIX=/usr',
                                     '-DCMAKE_INSTALL_COMPONENT=programs', '-P', str(ARGS.install_script)],
                                    capture_output=True, text=True, env=env, timeout=30)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            installed = Path(temporary) / 'usr/sbin/clamonacc'
            self.assertTrue(os.access(installed, os.X_OK), result.stdout)
            self.assertEqual(installed.read_bytes(), binary.read_bytes())


if __name__ == '__main__':
    unittest.main(argv=[__file__], verbosity=2)
