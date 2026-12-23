# Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

"""
Run clamscan ZIP tests.
"""

import re
import sys
import zlib
from pathlib import Path
from struct import pack
from zipfile import ZIP_DEFLATED, ZipFile

sys.path.append(str(Path(__file__).resolve().parents[1]))
import testcase


class TC(testcase.TestCase):
    @classmethod
    def setUpClass(cls):
        super(TC, cls).setUpClass()

        cls.testfile = cls.path_tmp / 'max-filesize.zip'
        with ZipFile(cls.testfile, 'w', ZIP_DEFLATED) as archive:
            archive.writestr('oversized.txt', b'A' * 4096)

    @classmethod
    def tearDownClass(cls):
        super(TC, cls).tearDownClass()

    def setUp(self):
        super(TC, self).setUp()

    def tearDown(self):
        super(TC, self).tearDown()
        self.verify_valgrind_log()

    def scan_archive(self, alert_exceeds_max):
        command = (
            '{valgrind} {valgrind_args} {clamscan} --max-filesize=1K '
            '--max-scansize=1M --alert-exceeds-max={alert_exceeds_max} '
            '-d {path_db} {testfile}'
        ).format(
            valgrind=TC.valgrind,
            valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan,
            alert_exceeds_max=alert_exceeds_max,
            path_db=TC.path_source / 'unit_tests' / 'input' / 'clamav.hdb',
            testfile=TC.testfile,
        )
        return self.execute_command(command)

    def test_decompressed_member_exceeds_max_file_size(self):
        self.step_name('Test ZIP member truncation honors AlertExceedsMax')

        output = self.scan_archive('yes')

        assert output.ec == 1
        self.verify_output(
            output.out,
            expected=['Heuristics.Limits.Exceeded.MaxFileSize FOUND'],
        )

    def test_decompressed_member_limit_alert_is_optional(self):
        self.step_name('Test ZIP member truncation alert remains opt-in')

        output = self.scan_archive('no')

        assert output.ec == 0
        self.verify_output(
            output.out,
            expected=[re.escape('{}: OK'.format(TC.testfile))],
            unexpected=['Heuristics.Limits.Exceeded.MaxFileSize'],
        )

    def test_other_compression_methods_exceed_max_file_size(self):
        self.step_name('Test ZIP member limits with other compression methods')

        for filename in ('clam.bz2.zip', 'clam.d64.zip', 'clam.impl.zip'):
            with self.subTest(filename=filename):
                testfile = (
                    TC.path_build
                    / 'unit_tests'
                    / 'input'
                    / 'clamav_hdb_scanfiles'
                    / filename
                )
                command = (
                    '{valgrind} {valgrind_args} {clamscan} --max-filesize=500 '
                    '--max-scansize=1M --alert-exceeds-max=yes '
                    '-d {path_db} {testfile}'
                ).format(
                    valgrind=TC.valgrind,
                    valgrind_args=TC.valgrind_args,
                    clamscan=TC.clamscan,
                    path_db=TC.path_source / 'unit_tests' / 'input' / 'clamav.hdb',
                    testfile=testfile,
                )
                output = self.execute_command(command)

                assert output.ec == 1
                self.verify_output(
                    output.out,
                    expected=['Heuristics.Limits.Exceeded.MaxFileSize FOUND'],
                )

    def make_zip64(self, testfile, payload, size_fields='both', descriptor=None,
                   local_values=None, include_directory=True):
        """Write small ZIP64 members that Python's writer would put in a 32-bit central directory."""
        name = b'zip64.txt'
        compressor = zlib.compressobj(wbits=-15)
        compressed = compressor.compress(payload) + compressor.flush()
        crc = zlib.crc32(payload)
        flags = 8 if descriptor is not None else 0
        if local_values is None:
            local_values = (0, 0) if flags else (len(payload), len(compressed))

        local_extra = pack('<HH', 1, 8 * len(local_values))
        local_extra += b''.join(pack('<Q', value) for value in local_values)
        local = pack(
            '<I5H3I2H', 0x04034B50, 45, flags, ZIP_DEFLATED, 0, 0,
            0 if flags else crc, 0xFFFFFFFF, 0xFFFFFFFF, len(name), len(local_extra),
        ) + name + local_extra + compressed
        if descriptor:
            if descriptor == 'signed':
                local += pack('<I', 0x08074B50)
            local += pack('<IQQ', crc, len(compressed), len(payload))

        if not include_directory:
            testfile.write_bytes(local)
            return

        # Offset is always represented in ZIP64. Only the size fields set to
        # the sentinel should consume bytes before it in the central extra.
        compressed_size = len(compressed)
        uncompressed_size = len(payload)
        values = []
        if size_fields in ('both', 'uncompressed'):
            uncompressed_size = 0xFFFFFFFF
            values.append(len(payload))
        if size_fields in ('both', 'compressed'):
            compressed_size = 0xFFFFFFFF
            values.append(len(compressed))
        values.append(0)
        extra = pack('<HH', 0xCAFE, 1) + b'X'
        extra += pack('<HH', 1, 8 * len(values))
        extra += b''.join(pack('<Q', value) for value in values)
        central = pack(
            '<I6H3I5H2I', 0x02014B50, 45, 45, flags, ZIP_DEFLATED, 0, 0,
            crc, compressed_size, uncompressed_size, len(name), len(extra),
            0, 0, 0, 0, 0xFFFFFFFF,
        ) + name + extra
        end = pack('<I4H2IH', 0x06054B50, 0, 0, 1, 1, len(central), len(local), 0)
        testfile.write_bytes(local + central + end)

    def scan_zip64_fixture(self, testfile, payload, options=''):
        db = TC.path_tmp / 'zip64.ndb'
        db.write_text('Test.Zip64Member:0:*:' + payload.hex() + '\n')
        command = ('{valgrind} {valgrind_args} {clamscan} {options} '
                   '-d {db} {testfile}').format(
            valgrind=TC.valgrind,
            valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan,
            options=options,
            db=db,
            testfile=testfile,
        )
        return self.execute_command(command)

    def test_zip64_resolves_local_and_central_sizes(self):
        payload = b'Harmless ZIP64 payload for the recursive scan regression'
        cases = [
            {'size_fields': 'both'},
            {'size_fields': 'uncompressed', 'descriptor': 'signed'},
            {'size_fields': 'compressed', 'descriptor': 'unsigned'},
            {'size_fields': 'neither', 'descriptor': 'signed'},
            {'include_directory': False},
        ]
        testfile = TC.path_tmp / 'zip64.zip'
        for options in cases:
            with self.subTest(options=options):
                self.make_zip64(testfile, payload, **options)
                output = self.scan_zip64_fixture(testfile, payload)
                assert output.ec == 1
                self.verify_output(output.out, expected=['Test.Zip64Member.UNOFFICIAL FOUND'])

    def test_zip64_rejects_invalid_local_sizes(self):
        payload = b'Harmless ZIP64 payload for the malformed header regression'
        testfile = TC.path_tmp / 'zip64-invalid.zip'
        compressor = zlib.compressobj(wbits=-15)
        compressed_size = len(compressor.compress(payload) + compressor.flush())
        for sizes in ((), (len(payload),), (len(payload), compressed_size + (1 << 32))):
            with self.subTest(sizes=sizes):
                self.make_zip64(testfile, payload, local_values=sizes)
                # A later independently valid member remains scannable.
                later_payload = b'Later deflated ZIP entry after a malformed ZIP64 member'
                with ZipFile(testfile, 'a', ZIP_DEFLATED) as archive:
                    archive.writestr('later.txt', later_payload)
                output = self.scan_zip64_fixture(testfile, payload)
                assert output.ec == 0
                output = self.scan_zip64_fixture(testfile, later_payload)
                assert output.ec == 1
                self.verify_output(output.out, expected=['Test.Zip64Member.UNOFFICIAL FOUND'])

    def test_zip64_member_honors_scan_limits(self):
        self.step_name('Test ZIP64 member limits with resolved sizes')
        payload = b'A' * 4096
        testfile = TC.path_tmp / 'zip64-limit.zip'
        self.make_zip64(testfile, payload)
        output = self.scan_zip64_fixture(
            testfile, b'an unrelated signature', '--max-filesize=1K --alert-exceeds-max=yes',
        )
        assert output.ec == 1
        self.verify_output(output.out, expected=['Heuristics.Limits.Exceeded.MaxFileSize FOUND'])
