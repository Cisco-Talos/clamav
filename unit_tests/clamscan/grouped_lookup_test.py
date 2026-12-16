"""Grouped literal lookup should preserve native verification and alert order."""

import os
import re
import sys
from collections import Counter
from unittest.mock import patch

sys.path.append('../unit_tests')
import testcase


class TC(testcase.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.rules = cls.path_tmp / 'grouped.ndb'
        cls.files = cls.path_tmp / 'grouped'
        cls.files.mkdir()

        def pattern(number):
            return '414243??' + f'C{number:03d}'.encode().hex() + '??46494e495348'

        lines = [f'Test.Grouped.{i}:0:*:{pattern(i)}' for i in range(96)]
        lines += [
            f'Test.Grouped.Alias:0:*:{pattern(4)}',
            f'Test.Grouped.Offset:0:16:{pattern(4)}',
            'Test.Grouped.Suffix:0:*:4243??43303034??46494e495348',
            'Test.Grouped.SharedKey:0:*:414243??43303034?046494e495348',
            'Test.Grouped.Multipart:0:*:4d554c5449424547494e{5-25}4d554c5449454e44',
        ]
        cls.rules.write_text('\n'.join(lines) + '\n')
        fixtures = {
            'multiple': b'ABC9C0040FINISH ABC9C0780FINISH',
            'miss': b'ABC9Z0000FINISH',
            'short': b'ends with ABC9',
            'boundary': b'x' * (131072 - 6) + b'ABC9C0040FINISH',
            'offset': b'abcdefghijklmnopABC9C0040FINISH',
            'multipart': b'MULTIBEGIN-padding-ABC9C0040FINISH MULTIEND',
        }
        for name, data in fixtures.items():
            (cls.files / name).write_bytes(data)

    def tearDown(self):
        super().tearDown()
        self.verify_valgrind_log()

    def scan(self, grouped, allmatches):
        options = '--allmatch' if allmatches else ''
        command = (
            f'{self.valgrind} {self.valgrind_args} "{self.clamscan}" --disable-cache '
            f'{options} -d "{self.rules}" "{self.files}"'
        )
        enabled = '1' if grouped else '0'
        overrides = {
            'CLAMAV_LITERAL_GUARD': enabled,
            'CLAMAV_LITERAL_GUARD_GROUP': enabled,
            'CLAMAV_LITERAL_GUARD_TRACE': enabled,
            'CLAMAV_LITERAL_GUARD_GROUP_CAP_BYTES': '4194304',
        }
        with patch.dict(os.environ, overrides):
            result = self.execute_command(command)
        self.assertEqual(result.ec, 1)
        alerts = {}
        for line in result.out.splitlines():
            match = re.fullmatch(r'(.+): (Test\.Grouped\.[^ ]+)\.UNOFFICIAL FOUND', line)
            if match:
                name = match.group(1).replace('\\', '/').rsplit('/', 1)[-1]
                alerts.setdefault(name, []).append(match.group(2))
        return alerts, result.err

    def test_grouped_matches_native(self):
        self.step_name('Grouped lookup preserves ordered detections and the short-buffer fallback')
        for allmatches in (False, True):
            with self.subTest(allmatches=allmatches):
                expected, _ = self.scan(False, allmatches)
                actual, trace = self.scan(True, allmatches)
                self.assertEqual(actual, expected)
                self.assertNotIn('miss', actual)
                self.assertNotIn('short', actual)
                self.assertRegex(trace, r'group_visits=[1-9][0-9]*')
                self.assertRegex(trace, r'group_hits=[1-9][0-9]*')
                self.assertRegex(trace, r'group_bounds=[1-9][0-9]*')
                self.assertTrue(actual['boundary'])
                if allmatches:
                    self.assertEqual(
                        Counter(actual['multiple']),
                        Counter('Test.Grouped.' + s for s in ('4', '78', 'Alias', 'Suffix', 'SharedKey')),
                    )
                    self.assertIn('Test.Grouped.Offset', actual['offset'])
                    self.assertIn('Test.Grouped.Multipart', actual['multipart'])
