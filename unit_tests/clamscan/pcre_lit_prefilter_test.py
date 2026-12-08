# Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

"""
Run clamscan tests for the required-literal prefilter of PCRE subsignatures.

A regex is not run on a buffer when none of the literals that every match must
contain occurs in it. The results must be the same as without the prefilter
(CLAMAV_PCRE_NO_PREFILTER), for regexes that have a literal and regexes that don't,
for offsets and ranges at the edges of the literal, the r/e/g flags, case-insensitive
regexes, escapes, alternations, --allmatch and low PCRE limits.
"""

import os
import re
import sys

sys.path.append('../unit_tests')
import testcase

MARK = 'MARKA'.encode().hex()

# (name, subsignature after the trigger); all signatures are 'MARK & regex'.
REGEXES = [
    ('Test.L.plain', '0/Renv_Bruna\\.jar/'),
    ('Test.L.class', '0/TELEX\\sRELEASE\\.exe/'),
    ('Test.L.hex', '0/\\x41\\x42C\\x44xyz/'),
    ('Test.L.hexbrace', '0/\\x{41}bcdef/'),
    ('Test.L.backslash', '0/dir\\\\file\\.txt/'),
    ('Test.L.octal', '0/\\0101xyzw/'),
    ('Test.L.nul', '0/abcd\\x00efgh/'),
    ('Test.L.nocase', '0/SeCrEt\\.DoC/i'),
    ('Test.L.nocase.inline', '0/(?i)SeCrEt\\.DoC/'),
    ('Test.L.nocase.nonascii', '0/\\xC4word\\.bin/i'),
    ('Test.L.case', '0/SeCrEt\\.DoC/'),
    ('Test.L.alt', '0/(invoice|receipt)\\d+\\.zip/'),
    ('Test.L.alt.top', '0/payload\\.vbs|dropper\\.js/'),
    ('Test.L.alt.short', '0/(ab|cd)efg/'),
    ('Test.L.opt', '0/(prefix)?middle\\d/'),
    ('Test.L.rep', '0/ab{2,}cdef/'),
    ('Test.L.rep.exact', '0/(xy){3}zz/'),
    ('Test.L.group', '0/(?:abc)(?<n>def)ghi/'),
    ('Test.L.lookahead', '0/(?=look)lookahead/'),
    ('Test.L.backref', '0/(echo)\\1chamber/'),
    ('Test.L.inline', '0/foo(?i)BARBAZ/'),
    ('Test.L.quoted', '0/\\Qa.b\\Ecdef/'),
    ('Test.L.extended', '0/ext ended # comment/x'),
    ('Test.L.anchor', '0/^linestart\\d/m'),
    ('Test.L.wordb', '0/\\bwordy\\b/'),
    ('Test.L.keep', '0/kept\\Kafter/'),
    ('Test.L.off0', '0:0/MARKAhead/'),
    ('Test.L.off.mid', '10:0/edge\\.lit/'),
    ('Test.L.off.mid.r', '10:0/edge\\.lit/r'),
    ('Test.L.off.range', '10,20:0/edge\\.lit/'),
    ('Test.L.off.range.e', '10,20:0/edge\\.lit/e'),
    ('Test.L.off.range.e2', '10,14:0/edge\\.lit/e'),
    ('Test.L.off.eof', 'EOF-12:0/edge\\.lit/'),
    ('Test.L.off.eof.e', 'EOF-20,12:0/edge\\.lit/e'),
    ('Test.L.global', '0/glob\\d/g'),
    ('Test.L.backtrack', '0/(a+)+bomb/'),
]
SIGS = [(name, '0&1', [MARK, sub]) for name, sub in REGEXES] + [
    ('Test.L.global.cnt', '0&1>2', [MARK, '0/glob\\d/g']),
    ('Test.L.chain', '0&1&2', [MARK, '0/Renv_Bruna\\.jar/', '1/TELEX\\sRELEASE/']),
    ('Test.L.zero', '1', [MARK, '0=0/Renv_Bruna\\.jar/']),
]

FILES = {
    'none': b'MARKA nothing to see here\n' + b'.' * 200,
    'plain': b'MARKA xx Renv_Bruna.jar yy\n',
    'plain.cut': b'MARKA xx Renv_Bruna.ja',
    'plain.start': b'Renv_Bruna.jar MARKA',
    'class': b'MARKA TELEX\tRELEASE.exe\n',
    'class.nolit': b'MARKA TELEX RELEASE_exe\n',
    'hex': b'MARKA ABCDxyz',
    'hexbrace': b'MARKA Abcdef',
    'backslash': b'MARKA dir\\file.txt',
    'octal': b'MARKA \x081xyzw',
    'nul': b'MARKA abcd\x00efgh',
    'nul.no': b'MARKA abcd efgh',
    'nocase': b'MARKA secret.doc',
    'nocase2': b'MARKA SECRET.DOC',
    'case': b'MARKA SeCrEt.DoC',
    'nonascii': b'MARKA \xe4WORD.BIN \xc4word.bin',
    'alt1': b'MARKA receipt123.zip',
    'alt2': b'MARKA invoice9.zip',
    'alt.top': b'MARKA dropper.js',
    'alt.short': b'MARKA cdefg',
    'opt': b'MARKA middle7',
    'rep': b'MARKA abbbcdef',
    'rep.exact': b'MARKA xyxyxyzz',
    'group': b'MARKA abcdefghi',
    'look': b'MARKA lookahead',
    'backref': b'MARKA echoechochamber',
    'inline': b'MARKA foobarbaz',
    'quoted': b'MARKA a.bcdef',
    'extended': b'MARKA extended',
    'anchor': b'MARKA\nlinestart5\n',
    'wordy': b'MARKA wordy!',
    'keep': b'MARKA keptafter',
    'off0': b'MARKAhead',
    'edge.10': b'MARKA.....edge.lit' + b'_' * 40,
    'edge.11': b'MARKA......edge.lit' + b'_' * 40,
    'edge.30': b'MARKA' + b'.' * 25 + b'edge.lit' + b'_' * 40,
    'edge.eof12': b'MARKA' + b'_' * 40 + b'edge.lit....',
    'edge.eof11': b'MARKA' + b'_' * 40 + b'edge.lit...',
    'edge.eof13': b'MARKA' + b'_' * 40 + b'edge.lit.....',
    'edge.eof20': b'MARKA' + b'_' * 40 + b'edge.lit' + b'.' * 12,
    'edge.cut': b'MARKA' + b'_' * 10 + b'edge.li',
    'glob': b'MARKA glob1 glob2 glob3',
    'glob.one': b'MARKA glob1',
    'bt': b'MARKA ' + b'a' * 30 + b'bomb',
    'bt.nolit': b'MARKA ' + b'a' * 30 + b'bom',
    'chain': b'MARKA Renv_Bruna.jar TELEX RELEASE',
    'nomark': b'Renv_Bruna.jar',
}

# Expected detections with --allmatch (files not listed: none).
EXPECTED_ALLMATCH = {
    'alt.short': ['Test.L.alt.short'],
    'alt.top': ['Test.L.alt.top'],
    'alt1': ['Test.L.alt'],
    'alt2': ['Test.L.alt'],
    'anchor': ['Test.L.anchor'],
    'backref': ['Test.L.backref'],
    'backslash': ['Test.L.backslash'],
    'bt': ['Test.L.backtrack'],
    'case': ['Test.L.case', 'Test.L.nocase', 'Test.L.nocase.inline'],
    'chain': ['Test.L.chain', 'Test.L.plain'],
    'class': ['Test.L.class'],
    'edge.10': ['Test.L.off.mid', 'Test.L.off.mid.r', 'Test.L.off.range', 'Test.L.off.range.e', 'Test.L.off.range.e2'],
    'edge.11': ['Test.L.off.mid.r', 'Test.L.off.range', 'Test.L.off.range.e', 'Test.L.off.range.e2'],
    'edge.30': ['Test.L.off.mid.r', 'Test.L.off.range'],
    'edge.eof11': ['Test.L.off.mid.r'],
    'edge.eof12': ['Test.L.off.eof', 'Test.L.off.mid.r'],
    'edge.eof13': ['Test.L.off.mid.r'],
    'edge.eof20': ['Test.L.off.eof.e', 'Test.L.off.mid.r'],
    'extended': ['Test.L.extended'],
    'glob': ['Test.L.global', 'Test.L.global.cnt'],
    'glob.one': ['Test.L.global'],
    'group': ['Test.L.alt.short', 'Test.L.group'],
    'hex': ['Test.L.hex'],
    'hexbrace': ['Test.L.hexbrace'],
    'inline': ['Test.L.inline'],
    'keep': ['Test.L.keep'],
    'look': ['Test.L.lookahead'],
    'nocase': ['Test.L.nocase', 'Test.L.nocase.inline'],
    'nocase2': ['Test.L.nocase', 'Test.L.nocase.inline'],
    'nomark': ['Test.L.zero'],
    'nonascii': ['Test.L.nocase.nonascii'],
    'nul': ['Test.L.nul'],
    'octal': ['Test.L.octal'],
    'off0': ['Test.L.off0'],
    'opt': ['Test.L.opt'],
    'plain': ['Test.L.plain'],
    'plain.start': ['Test.L.plain'],
    'quoted': ['Test.L.quoted'],
    'rep': ['Test.L.rep'],
    'rep.exact': ['Test.L.rep.exact'],
    'wordy': ['Test.L.wordb'],
}


class TC(testcase.TestCase):
    @classmethod
    def setUpClass(cls):
        super(TC, cls).setUpClass()

        TC.path_db = TC.path_tmp / 'database'
        TC.path_db.mkdir(parents=True)

        lines = []
        for name, logic, subsigs in SIGS:
            lines.append('{};Engine:81-255,Target:0;{};{}'.format(name, logic, ';'.join(subsigs)))
        (TC.path_db / 'pcrelit.ldb').write_text('\n'.join(lines) + '\n')

        TC.path_files = TC.path_tmp / 'pcrelit_files'
        TC.path_files.mkdir(parents=True)
        for name, data in FILES.items():
            (TC.path_files / name).write_bytes(data)

    @classmethod
    def tearDownClass(cls):
        super(TC, cls).tearDownClass()

    def setUp(self):
        super(TC, self).setUp()

    def tearDown(self):
        super(TC, self).tearDown()
        self.verify_valgrind_log()

    def scan(self, extra_args, prefilter, db='pcrelit.ldb', files=None):
        command = '{valgrind} {valgrind_args} {clamscan} -d {path_db} -r {extra_args} {path_files}'.format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, clamscan=TC.clamscan,
            path_db=TC.path_db / db,
            extra_args=extra_args,
            path_files=files or TC.path_files,
        )
        # The kill switch goes through this process's environment, which the command inherits on every platform
        # (the Windows shell has no NAME=value prefix, and execute_command() passes no env_vars on Windows).
        if not prefilter:
            os.environ['CLAMAV_PCRE_NO_PREFILTER'] = '1'
        try:
            output = self.execute_command(command)
        finally:
            os.environ.pop('CLAMAV_PCRE_NO_PREFILTER', None)

        assert output.ec == 1  # virus

        found = {name: set() for name in FILES}
        for line in output.out.splitlines():
            match = re.match(r'^(.*): (\S+)\.UNOFFICIAL FOUND$', line)
            if match:
                found[match.group(1).replace('\\', '/').split('/')[-1]].add(match.group(2))
        return found, output

    def compare(self, extra_args):
        with_pf, _    = self.scan(extra_args, True)
        without_pf, _ = self.scan(extra_args, False)
        for name in FILES:
            assert with_pf[name] == without_pf[name], '{}: {} with the prefilter, {} without'.format(
                name, sorted(with_pf[name]), sorted(without_pf[name]))
        return with_pf

    def test_prefilter_same_results(self):
        self.step_name('PCRE literal prefilter: same detections as without it')

        found = self.compare('')
        for name in FILES:
            assert len(found[name]) <= 1 and found[name] <= set(EXPECTED_ALLMATCH.get(name, [])), name

    def test_prefilter_same_results_allmatch(self):
        self.step_name('PCRE literal prefilter: same detections with --allmatch')

        found = self.compare('--allmatch')
        for name in FILES:
            assert found[name] == set(EXPECTED_ALLMATCH.get(name, [])), '{}: found {}, expected {}'.format(
                name, sorted(found[name]), EXPECTED_ALLMATCH.get(name, []))

    def test_prefilter_same_results_low_limits(self):
        self.step_name('PCRE literal prefilter: same detections with low PCRE limits')

        # the backtracking regex stops at the limit and doesn't match
        found = self.compare('--allmatch --pcre-match-limit=200 --pcre-recmatch-limit=5')
        for name in FILES:
            expected = set(EXPECTED_ALLMATCH.get(name, [])) - {'Test.L.backtrack'}
            assert found[name] == expected, '{}: found {}, expected {}'.format(name, sorted(found[name]), sorted(expected))

    def test_prefilter_debug(self):
        self.step_name('PCRE literal prefilter: debug output and kill switch')

        _, output = self.scan('--debug', True)
        assert re.search(r'required-literal prefilter for \d+ of \d+ regexes', output.err)
        skipped = [int(m) for m in re.findall(r'required-literal prefilter skipped (\d+) of', output.err)]
        assert skipped and max(skipped) > 0

        _, output = self.scan('--debug', False)
        assert 'required-literal prefilter' not in output.err

    def test_prefilter_dense_prefix(self):
        self.step_name('PCRE literal prefilter: literals sharing a long repeated prefix fall back to PCRE')

        # 16 regexes A{254}B0 .. A{254}B15 and 1 MiB of 'A': every position matches the literals' first bytes, so
        # verifying them would cost up to 16 * 256 bytes per position. The prefilter stops at its work budget and the
        # regexes run as without it: the same (no) detections, and the debug output says so.
        (TC.path_db / 'dense.ldb').write_text(''.join(
            'Test.L.dense{n};Engine:81-255,Target:0;0&1;{mark};0/A{{254}}B{n}/\n'.format(n=n, mark=MARK) for n in range(16)))
        files = TC.path_tmp / 'dense_files'
        files.mkdir(parents=True, exist_ok=True)
        (files / 'dense').write_bytes(b'MARKA' + b'A' * (1024 * 1024))
        (files / 'dense.hit').write_bytes(b'MARKA' + b'A' * (1024 * 1024) + b'B7')

        results = {}
        for prefilter in (True, False):
            command = '{valgrind} {valgrind_args} {clamscan} -d {db} -r --allmatch --debug {files}'.format(
                valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, clamscan=TC.clamscan,
                db=TC.path_db / 'dense.ldb', files=files)
            if not prefilter:
                os.environ['CLAMAV_PCRE_NO_PREFILTER'] = '1'
            try:
                output = self.execute_command(command)
            finally:
                os.environ.pop('CLAMAV_PCRE_NO_PREFILTER', None)
            assert output.ec == 1  # dense.hit
            results[prefilter] = sorted(re.findall(r'(dense(?:\.hit)?): (\S+)\.UNOFFICIAL FOUND', output.out))
            if prefilter:
                assert 'required-literal prefilter stopped: too much verification work' in output.err
        assert results[True] == results[False] == [('dense.hit', 'Test.L.dense7')], results

