# Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

"""
Run clamscan HWP3 tests.
"""

import hashlib
import re
import struct
import sys
import zlib
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[1]))
import testcase


FONT_TABLES_AND_STYLES = bytes(2 * 7 + 2)  # Seven empty font tables and no styles.
EMPTY_PARAGRAPH = FONT_TABLES_AND_STYLES + bytes(43)
# A long paragraph header with an impossible line count.
MALFORMED_PARAGRAPH = FONT_TABLES_AND_STYLES + struct.pack('<BHHB', 0, 1, 0xffff, 0)


def info_block(infoid, payload=b''):
    return struct.pack('<II', infoid, len(payload)) + payload


class TC(testcase.TestCase):
    @classmethod
    def setUpClass(cls):
        super(TC, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TC, cls).tearDownClass()

    def setUp(self):
        super(TC, self).setUp()

    def tearDown(self):
        super(TC, self).tearDown()
        self.verify_valgrind_log()

    def scan_hwp3(self, content, signature_bytes, *, compressed=False, expected_found=True):
        testfile = TC.path_tmp / 'document.hwp'
        path_db = TC.path_tmp / 'hwp3-attachment.hdb'

        docinfo = bytearray(128)
        if compressed:
            docinfo[124] = 1  # Compression flag.
            compressor = zlib.compressobj(wbits=-zlib.MAX_WBITS)
            content = compressor.compress(content) + compressor.flush()

        hwp3 = b'HWP Document File V3.00 \x1a\x01\x02\x03\x04\x05'
        testfile.write_bytes(hwp3 + docinfo + bytes(1008) + content)

        path_db.write_text(
            '{}:{}:HWP3_NESTED_CONTENT\n'.format(
                hashlib.sha256(signature_bytes).hexdigest(), len(signature_bytes)
            )
        )

        command = (
            '{valgrind} {valgrind_args} {clamscan} --scan-hwp3=yes '
            '-d {path_db} {testfile}'
        ).format(
            valgrind=TC.valgrind,
            valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan,
            path_db=path_db,
            testfile=testfile,
        )
        output = self.execute_command(command)
        detection = re.escape('HWP3_NESTED_CONTENT.UNOFFICIAL FOUND')
        if expected_found:
            assert output.ec == 1
            self.verify_output(output.out, expected=[detection])
        else:
            assert output.ec == 0
            self.verify_output(output.out, unexpected=[detection])

    def test_malformed_paragraph_does_not_skip_attachment(self):
        payload = b'hwp3-attachment-after-malformed-paragraph'
        content = MALFORMED_PARAGRAPH + info_block(2, payload) + info_block(0)
        self.scan_hwp3(content, payload)

    def test_short_image_blocks_do_not_skip_attachment(self):
        payload = b'hwp3-attachment-after-short-image-blocks'
        for infoid, prefix_size in ((1, 32), (6, 324)):
            with self.subTest(infoid=infoid):
                image = info_block(infoid, bytes(prefix_size - 1))
                content = EMPTY_PARAGRAPH + image + info_block(2, payload) + info_block(0)
                self.scan_hwp3(content, payload)

    def test_recover_attachment_at_eof(self):
        # The header straddles the boundary of the backward read window.
        payload = b'A' * (8192 - 11)
        self.scan_hwp3(MALFORMED_PARAGRAPH + info_block(2, payload), payload)

    def test_recover_past_early_terminator(self):
        decoy = info_block(2, b'unrelated paragraph text') + info_block(0)
        payload = b'hwp3-attachment-after-decoy'
        content = MALFORMED_PARAGRAPH + decoy + info_block(2, payload) + info_block(0)
        self.scan_hwp3(content, payload)

    def test_empty_image_payload_does_not_scan_remainder(self):
        remainder = info_block(4, b'presentation settings') + info_block(0)
        for infoid, prefix_size in ((1, 32), (6, 324)):
            with self.subTest(infoid=infoid):
                content = EMPTY_PARAGRAPH + info_block(infoid, bytes(prefix_size)) + remainder
                self.scan_hwp3(content, remainder, expected_found=False)

    def test_recover_hypertext_macros(self):
        macro = b'hwp3-hypertext-macro'.ljust(325, b'X')
        record = bytes(288) + macro + bytes(4)
        content = MALFORMED_PARAGRAPH + info_block(3, record) + info_block(0)
        self.scan_hwp3(content, macro)

    def test_recover_consecutive_unknown_blocks(self):
        payload = b'hwp3-first-unknown-attachment'
        following = info_block(0x103, b'second unknown attachment')
        content = MALFORMED_PARAGRAPH + info_block(0x102, payload) + following + info_block(0)
        self.scan_hwp3(content, payload)

    def test_recover_compressed_attachment(self):
        payload = b'hwp3-compressed-image-payload'
        image = info_block(1, bytes(32) + payload)
        content = MALFORMED_PARAGRAPH + image + info_block(0)
        self.scan_hwp3(content, payload, compressed=True)

    def test_compressed_stream_fallback_without_candidate(self):
        content = MALFORMED_PARAGRAPH + b'no information blocks in this stream'
        self.scan_hwp3(content, content, compressed=True)
