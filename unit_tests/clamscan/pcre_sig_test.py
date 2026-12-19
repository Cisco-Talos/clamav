# Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

"""
Run clamscan tests for logical signatures with PCRE subsignatures: flags, offsets,
trigger expressions, identical regexes used by several signatures, and the
PCRE match limits.
"""

import re
import sys

sys.path.append('../unit_tests')
import testcase

MARK_A = 'MARKA'.encode().hex()
MARK_B = 'MARKB'.encode().hex()

# (name, logical expression, subsignatures)
# Several signatures share a regex with different offsets, flags or triggers,
# and some triggers are satisfied when none of the subsignatures matched.
SIGS = [
    ('Test.P.basic', '0&1', [MARK_A, '0/foo\\d+bar/']),
    ('Test.P.basic.dup1', '0&1', [MARK_A, '0/foo\\d+bar/']),
    ('Test.P.basic.dup2', '0|1', [MARK_B, '0=0/foo\\d+bar/']),
    ('Test.P.basic.dup3', '1', [MARK_A, '0>1/foo\\d+bar/']),
    ('Test.P.nocase', '0&1', [MARK_A, '0/FOO\\d+BAR/i']),
    ('Test.P.global.cnt', '0&1>2', [MARK_A, '0/foo\\d+bar/g']),
    ('Test.P.global.cnt.dup', '0&1>2', [MARK_A, '0/foo\\d+bar/g']),
    ('Test.P.global.eq', '0&1=1', [MARK_A, '0/foo\\d+bar/g']),
    ('Test.P.nonglobal.eq', '0&1=1', [MARK_A, '0/foo\\d+bar/']),
    ('Test.P.anchored0', '0&1', [MARK_A, '0:0/MARKA/']),
    ('Test.P.anchored0.dup', '0&1', [MARK_A, '0:0/MARKA/']),
    ('Test.P.off.range', '0&1', [MARK_A, '0,40:0/foo\\d+bar/']),
    ('Test.P.off.range.e', '0&1', [MARK_A, '0,40:0/foo\\d+bar/e']),
    ('Test.P.off.range.r', '0&1', [MARK_A, '0,40:0/foo\\d+bar/r']),
    ('Test.P.off.eof', '0&1', [MARK_A, 'EOF-30:0/foo\\d+bar/']),
    ('Test.P.off.eof.dup', '0&1', [MARK_A, 'EOF-30:0/foo\\d+bar/']),
    ('Test.P.off.eof.e', '0&1', [MARK_A, 'EOF-30,30:0/foo\\d+bar/e']),
    ('Test.P.flagA', '0&1', [MARK_A, '0/MARKA/A']),
    ('Test.P.dotall', '0&1', [MARK_A, '0/start.+end/s']),
    ('Test.P.nodotall', '0&1', [MARK_A, '0/start.+end/']),
    ('Test.P.multi', '0&1', [MARK_A, '0/^line2$/m']),
    ('Test.P.ungreedy', '0&1', [MARK_A, '0/foo\\d+?/U']),
    ('Test.P.trig.and', '0&1&2', [MARK_A, MARK_B, '0&1/foo\\d+bar/']),
    ('Test.P.trig.or', '(0|1)&2', [MARK_A, MARK_B, '0|1/foo\\d+bar/']),
    ('Test.P.trig.cnt', '0&1', [MARK_A, '0>1/foo\\d+bar/']),
    ('Test.P.trig.zero', '2', [MARK_A, MARK_B, '(0|1)=0/plain\\s+text/']),
    ('Test.P.trig.zero.dup', '1', [MARK_A, '0=0/plain\\s+text/']),
    ('Test.P.chain', '0&1&2', [MARK_A, '0/foo\\d+bar/', '1/baz(\\d)/']),
    ('Test.P.backtrack', '0&1', [MARK_A, '0/(a+)+b/']),
    ('Test.P.backtrack.dup', '0&1', [MARK_A, '0/(a+)+b/']),
    ('Test.P.capture', '0&1', [MARK_A, '0/(?P<n>foo)(\\d+)(bar)/']),
]

FILES = {
    'none': b'nothing here\n',
    'a_only': b'MARKA\nplain   text\n',
    'plain': b'just plain text\n',
    'a_foo': b'MARKA foo123bar\n',
    'a_foo3': b'MARKA foo1bar foo22bar foo333bar baz7\n',
    'aa_foo': b'MARKA x MARKA foo9bar\n',
    'b_foo': b'MARKB foo5bar\n',
    'ab_foo': b'MARKA MARKB foo5bar FOO6BAR\n',
    'late': b'MARKA' + b'.' * 100 + b'foo1bar' + b'-' * 10,
    'early': b'MARKA foo1bar' + b'.' * 100,
    'dotall': b'MARKA start\nmiddle\nend\n',
    'multi': b'MARKA\nline1\nline2\nline3\n',
    'bt': b'MARKA ' + b'a' * 40 + b'c\n',
    'bt2': b'MARKA ' + b'a' * 25 + b'b\n',
    'manyfoo': b'MARKA ' + b'foo1bar ' * 50,
}

# Expected detections with the default PCRE match limits.
EXPECTED = {
    'none': [],
    'a_only': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.flagA', 'Test.P.trig.zero', 'Test.P.trig.zero.dup'],
    'plain': ['Test.P.trig.zero', 'Test.P.trig.zero.dup'],
    'a_foo': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.basic', 'Test.P.basic.dup1', 'Test.P.basic.dup2', 'Test.P.capture', 'Test.P.flagA', 'Test.P.global.eq', 'Test.P.nocase', 'Test.P.nonglobal.eq', 'Test.P.off.range', 'Test.P.off.range.e', 'Test.P.off.range.r', 'Test.P.trig.or', 'Test.P.ungreedy'],
    'a_foo3': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.basic', 'Test.P.basic.dup1', 'Test.P.basic.dup2', 'Test.P.capture', 'Test.P.chain', 'Test.P.flagA', 'Test.P.global.cnt', 'Test.P.global.cnt.dup', 'Test.P.nocase', 'Test.P.nonglobal.eq', 'Test.P.off.eof.e', 'Test.P.off.range', 'Test.P.off.range.e', 'Test.P.off.range.r', 'Test.P.trig.or', 'Test.P.ungreedy'],
    'aa_foo': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.basic', 'Test.P.basic.dup1', 'Test.P.basic.dup2', 'Test.P.basic.dup3', 'Test.P.capture', 'Test.P.flagA', 'Test.P.global.eq', 'Test.P.nocase', 'Test.P.nonglobal.eq', 'Test.P.off.range', 'Test.P.off.range.e', 'Test.P.off.range.r', 'Test.P.trig.cnt', 'Test.P.trig.or', 'Test.P.ungreedy'],
    'b_foo': ['Test.P.basic.dup2', 'Test.P.trig.or'],
    'ab_foo': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.basic', 'Test.P.basic.dup1', 'Test.P.basic.dup2', 'Test.P.capture', 'Test.P.flagA', 'Test.P.global.eq', 'Test.P.nocase', 'Test.P.nonglobal.eq', 'Test.P.off.range', 'Test.P.off.range.e', 'Test.P.off.range.r', 'Test.P.trig.and', 'Test.P.trig.or', 'Test.P.ungreedy'],
    'late': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.basic', 'Test.P.basic.dup1', 'Test.P.basic.dup2', 'Test.P.capture', 'Test.P.flagA', 'Test.P.global.eq', 'Test.P.nocase', 'Test.P.nonglobal.eq', 'Test.P.off.eof.e', 'Test.P.trig.or', 'Test.P.ungreedy'],
    'early': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.basic', 'Test.P.basic.dup1', 'Test.P.basic.dup2', 'Test.P.capture', 'Test.P.flagA', 'Test.P.global.eq', 'Test.P.nocase', 'Test.P.nonglobal.eq', 'Test.P.off.range', 'Test.P.off.range.e', 'Test.P.off.range.r', 'Test.P.trig.or', 'Test.P.ungreedy'],
    'dotall': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.dotall', 'Test.P.flagA'],
    'multi': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.flagA', 'Test.P.multi'],
    'bt': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.flagA'],
    'bt2': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.backtrack', 'Test.P.backtrack.dup', 'Test.P.flagA'],
    'manyfoo': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.basic', 'Test.P.basic.dup1', 'Test.P.basic.dup2', 'Test.P.capture', 'Test.P.flagA', 'Test.P.global.cnt', 'Test.P.global.cnt.dup', 'Test.P.nocase', 'Test.P.nonglobal.eq', 'Test.P.off.eof.e', 'Test.P.off.range', 'Test.P.off.range.e', 'Test.P.off.range.r', 'Test.P.trig.or', 'Test.P.ungreedy'],
}

# Expected detections with --pcre-match-limit=200 --pcre-recmatch-limit=5:
# the backtracking regex stops at the limit and doesn't match, even though it
# would match with the default limits.
EXPECTED_LOW_LIMITS = {
    'none': [],
    'a_only': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.flagA', 'Test.P.trig.zero', 'Test.P.trig.zero.dup'],
    'plain': ['Test.P.trig.zero', 'Test.P.trig.zero.dup'],
    'a_foo': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.basic', 'Test.P.basic.dup1', 'Test.P.basic.dup2', 'Test.P.capture', 'Test.P.flagA', 'Test.P.global.eq', 'Test.P.nocase', 'Test.P.nonglobal.eq', 'Test.P.off.range', 'Test.P.off.range.e', 'Test.P.off.range.r', 'Test.P.trig.or', 'Test.P.ungreedy'],
    'a_foo3': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.basic', 'Test.P.basic.dup1', 'Test.P.basic.dup2', 'Test.P.capture', 'Test.P.chain', 'Test.P.flagA', 'Test.P.global.cnt', 'Test.P.global.cnt.dup', 'Test.P.nocase', 'Test.P.nonglobal.eq', 'Test.P.off.eof.e', 'Test.P.off.range', 'Test.P.off.range.e', 'Test.P.off.range.r', 'Test.P.trig.or', 'Test.P.ungreedy'],
    'aa_foo': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.basic', 'Test.P.basic.dup1', 'Test.P.basic.dup2', 'Test.P.basic.dup3', 'Test.P.capture', 'Test.P.flagA', 'Test.P.global.eq', 'Test.P.nocase', 'Test.P.nonglobal.eq', 'Test.P.off.range', 'Test.P.off.range.e', 'Test.P.off.range.r', 'Test.P.trig.cnt', 'Test.P.trig.or', 'Test.P.ungreedy'],
    'b_foo': ['Test.P.basic.dup2', 'Test.P.trig.or'],
    'ab_foo': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.basic', 'Test.P.basic.dup1', 'Test.P.basic.dup2', 'Test.P.capture', 'Test.P.flagA', 'Test.P.global.eq', 'Test.P.nocase', 'Test.P.nonglobal.eq', 'Test.P.off.range', 'Test.P.off.range.e', 'Test.P.off.range.r', 'Test.P.trig.and', 'Test.P.trig.or', 'Test.P.ungreedy'],
    'late': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.basic', 'Test.P.basic.dup1', 'Test.P.basic.dup2', 'Test.P.capture', 'Test.P.flagA', 'Test.P.global.eq', 'Test.P.nocase', 'Test.P.nonglobal.eq', 'Test.P.off.eof.e', 'Test.P.trig.or', 'Test.P.ungreedy'],
    'early': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.basic', 'Test.P.basic.dup1', 'Test.P.basic.dup2', 'Test.P.capture', 'Test.P.flagA', 'Test.P.global.eq', 'Test.P.nocase', 'Test.P.nonglobal.eq', 'Test.P.off.range', 'Test.P.off.range.e', 'Test.P.off.range.r', 'Test.P.trig.or', 'Test.P.ungreedy'],
    'dotall': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.dotall', 'Test.P.flagA'],
    'multi': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.flagA', 'Test.P.multi'],
    'bt': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.flagA'],
    'bt2': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.flagA'],
    'manyfoo': ['Test.P.anchored0', 'Test.P.anchored0.dup', 'Test.P.basic', 'Test.P.basic.dup1', 'Test.P.basic.dup2', 'Test.P.capture', 'Test.P.flagA', 'Test.P.global.cnt', 'Test.P.global.cnt.dup', 'Test.P.nocase', 'Test.P.nonglobal.eq', 'Test.P.off.eof.e', 'Test.P.off.range', 'Test.P.off.range.e', 'Test.P.off.range.r', 'Test.P.trig.or', 'Test.P.ungreedy'],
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
        (TC.path_db / 'pcre.ldb').write_text('\n'.join(lines) + '\n')

        TC.path_files = TC.path_tmp / 'pcre_files'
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

    def scan_and_check(self, extra_args, expected):
        command = '{valgrind} {valgrind_args} {clamscan} -d {path_db} -r --allmatch {extra_args} {path_files}'.format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, clamscan=TC.clamscan,
            path_db=TC.path_db / 'pcre.ldb',
            extra_args=extra_args,
            path_files=TC.path_files,
        )
        output = self.execute_command(command)

        assert output.ec == 1  # virus

        found = {name: set() for name in FILES}
        for line in output.out.splitlines():
            match = re.match(r'^(.*): (\S+)\.UNOFFICIAL FOUND$', line)
            if match:
                found[match.group(1).replace('\\', '/').split('/')[-1]].add(match.group(2))

        for name in FILES:
            assert found[name] == set(expected[name]), '{}: found {}, expected {}'.format(
                name, sorted(found[name]), sorted(expected[name]))

    def test_pcre_sigs(self):
        self.step_name('Test logical signatures with PCRE subsignatures')

        self.scan_and_check('', EXPECTED)

    def test_pcre_sigs_low_limits(self):
        self.step_name('Test logical signatures with PCRE subsignatures and low PCRE match limits')

        self.scan_and_check('--pcre-match-limit=200 --pcre-recmatch-limit=5', EXPECTED_LOW_LIMITS)
