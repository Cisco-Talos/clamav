# Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

"""
Run clamscan tests for the evaluation of logical signature expressions.
"""

import re
import sys

sys.path.append('../unit_tests')
import testcase

TOKENS = ['LSIGTOKEN_A', 'LSIGTOKEN_B', 'LSIGTOKEN_C']

# Logical expressions covering the operators, count modifiers and nesting forms,
# including expressions that match when none of the subsigs matched.
SIGS = [
    ('Test.Lsig.And', '0&1'),
    ('Test.Lsig.Or', '0|1'),
    ('Test.Lsig.CountGt', '0>1'),
    ('Test.Lsig.CountEq', '0=2'),
    ('Test.Lsig.CountLt', '0<2'),
    ('Test.Lsig.GroupGt', '(0|1)>2'),
    ('Test.Lsig.GroupDistinct', '(0|1|2)>1,2'),
    ('Test.Lsig.GroupNone', '(0|1)=0'),
    ('Test.Lsig.AndNot', '0&1=0'),
    ('Test.Lsig.Nested', '((0|1)>1,2)&2'),
    ('Test.Lsig.Mixed', '(0&1)|2'),
]

# Number of times each token is present in each file.
FILES = {
    'lsig_000': (0, 0, 0),
    'lsig_100': (1, 0, 0),
    'lsig_200': (2, 0, 0),
    'lsig_300': (3, 0, 0),
    'lsig_110': (1, 1, 0),
    'lsig_011': (0, 1, 1),
    'lsig_210': (2, 1, 0),
    'lsig_111': (1, 1, 1),
}

EXPECTED = {
    'lsig_000': ['Test.Lsig.CountLt', 'Test.Lsig.GroupNone'],
    'lsig_100': ['Test.Lsig.AndNot', 'Test.Lsig.CountLt', 'Test.Lsig.GroupNone', 'Test.Lsig.Or'],
    'lsig_200': ['Test.Lsig.AndNot', 'Test.Lsig.CountEq', 'Test.Lsig.CountGt', 'Test.Lsig.CountLt', 'Test.Lsig.GroupNone', 'Test.Lsig.Or'],
    'lsig_300': ['Test.Lsig.AndNot', 'Test.Lsig.CountGt', 'Test.Lsig.CountLt', 'Test.Lsig.GroupGt', 'Test.Lsig.GroupNone', 'Test.Lsig.Or'],
    'lsig_110': ['Test.Lsig.And', 'Test.Lsig.CountLt', 'Test.Lsig.GroupDistinct', 'Test.Lsig.GroupNone', 'Test.Lsig.Mixed', 'Test.Lsig.Or'],
    'lsig_011': ['Test.Lsig.CountLt', 'Test.Lsig.GroupDistinct', 'Test.Lsig.GroupNone', 'Test.Lsig.Mixed', 'Test.Lsig.Or'],
    'lsig_210': ['Test.Lsig.And', 'Test.Lsig.CountEq', 'Test.Lsig.CountGt', 'Test.Lsig.CountLt', 'Test.Lsig.GroupDistinct', 'Test.Lsig.GroupGt', 'Test.Lsig.GroupNone', 'Test.Lsig.Mixed', 'Test.Lsig.Or'],
    'lsig_111': ['Test.Lsig.And', 'Test.Lsig.CountLt', 'Test.Lsig.GroupDistinct', 'Test.Lsig.GroupNone', 'Test.Lsig.Mixed', 'Test.Lsig.Nested', 'Test.Lsig.Or'],
}


class TC(testcase.TestCase):
    @classmethod
    def setUpClass(cls):
        super(TC, cls).setUpClass()

        TC.path_db = TC.path_tmp / 'database'
        TC.path_db.mkdir(parents=True)

        lines = []
        for name, logic in SIGS:
            subsigs = max(int(i) for i in re.findall(r'(?<![=<>,\d])(\d+)', logic)) + 1
            lines.append('{};Engine:81-255,Target:0;{};{}'.format(
                name, logic, ';'.join(token.encode().hex() for token in TOKENS[:subsigs])))
        (TC.path_db / 'lsig.ldb').write_text('\n'.join(lines) + '\n')

        TC.path_files = TC.path_tmp / 'lsig_files'
        TC.path_files.mkdir(parents=True)
        for name, counts in FILES.items():
            data = b'start\n'
            for token, count in zip(TOKENS, counts):
                data += (token.encode() + b'\n') * count
            (TC.path_files / name).write_bytes(data)

    @classmethod
    def tearDownClass(cls):
        super(TC, cls).tearDownClass()

    def setUp(self):
        super(TC, self).setUp()

    def tearDown(self):
        super(TC, self).tearDown()
        self.verify_valgrind_log()

    def test_lsig_expressions(self):
        self.step_name('Test the evaluation of logical expressions, including lsigs that match without subsig matches')

        command = '{valgrind} {valgrind_args} {clamscan} -d {path_db} -r --allmatch {path_files}'.format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, clamscan=TC.clamscan,
            path_db=TC.path_db / 'lsig.ldb',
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
            assert found[name] == set(EXPECTED[name]), '{}: found {}, expected {}'.format(
                name, sorted(found[name]), sorted(EXPECTED[name]))
