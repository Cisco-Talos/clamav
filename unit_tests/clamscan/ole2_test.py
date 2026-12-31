# Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

"""
Run clamscan tests for OLE2 stream scanning errors.
"""

import lzma
import re
import struct
import sys
import zlib
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parents[1]))
import testcase


FREE = 0xFFFFFFFF
END = 0xFFFFFFFE
FATSECT = 0xFFFFFFFD
NOSTREAM = 0xFFFFFFFF


def _make_xz(payload, dict_property=None):
    raw = bytearray(
        lzma.compress(
            payload,
            format=lzma.FORMAT_XZ,
            check=lzma.CHECK_CRC32,
            filters=[{'id': lzma.FILTER_LZMA2, 'dict_size': 1 << 16}],
        )
    )
    size = (raw[12] + 1) * 4
    header = raw[12:12 + size]
    assert header[1] == 0 and header[2] == 0x21 and header[3] == 0x01
    if dict_property is not None:
        header[4] = dict_property
    header[size - 4:size] = struct.pack('<I', zlib.crc32(bytes(header[:size - 4])))
    raw[12:12 + size] = header
    return bytes(raw)


def _dir_entry(name, kind, right, child, start, size):
    if name is None:
        return struct.pack(
            '<64sHBBIII16sIQQIQ',
            b'',
            0,
            0,
            0,
            NOSTREAM,
            NOSTREAM,
            NOSTREAM,
            b'\0' * 16,
            0,
            0,
            0,
            0,
            0,
        )
    encoded = (name + '\0').encode('utf-16-le')
    return struct.pack(
        '<64sHBBIII16sIQQIQ',
        encoded,
        len(encoded),
        kind,
        1,
        NOSTREAM,
        right,
        child,
        b'\0' * 16,
        0,
        0,
        0,
        start,
        size,
    )


def _write_workbook(path, payload):
    assert len(payload) <= 4096
    header = bytearray(512)
    header[0:8] = bytes.fromhex('D0CF11E0A1B11AE1')
    struct.pack_into('<HHHHH', header, 24, 0x3E, 3, 0xFFFE, 9, 6)
    struct.pack_into('<IIIIIIIII', header, 40, 0, 1, 1, 0, 4096, END, 0, END, 0)
    struct.pack_into('<109I', header, 76, *([0] + [FREE] * 108))
    fat = [
        FATSECT,
        END,
        3,
        4,
        5,
        6,
        7,
        8,
        9,
        END,
        11,
        12,
        13,
        14,
        15,
        16,
        17,
        END,
    ]
    fat += [FREE] * (128 - len(fat))
    directory = (
        _dir_entry('Root Entry', 5, NOSTREAM, 1, END, 0)
        + _dir_entry('Workbook', 2, 2, NOSTREAM, 2, 4096)
        + _dir_entry('Data', 2, NOSTREAM, NOSTREAM, 10, 4096)
        + _dir_entry(None, 0, 0, 0, 0, 0)
    )
    path.write_bytes(
        bytes(header)
        + struct.pack('<128I', *fat)
        + directory
        + b'\x00' * 4096
        + payload.ljust(4096, b'\x00')
    )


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

    def test_workbook_propagates_embedded_stream_error(self):
        self.step_name('Test OLE2 workbook propagates embedded stream scan errors')

        marker = b'CLAMAV_OLE2_WORKBOOK_STREAM_ERROR'
        payload = (marker + b'\n') * 200
        bad_workbook = TC.path_tmp / 'workbook-bad.xls'
        good_workbook = TC.path_tmp / 'workbook-good.xls'
        signature = TC.path_tmp / 'ole2-stream-marker.ndb'
        _write_workbook(bad_workbook, _make_xz(payload, 40))
        _write_workbook(good_workbook, _make_xz(payload))
        signature.write_text(
            'OLE2.Workbook.Stream:0:*:{}\n'.format(marker.hex())
        )

        command = (
            '{valgrind} {valgrind_args} {clamscan} '
            '-d {signature} {testfile}'
        )
        bad_output = self.execute_command(
            command.format(
                valgrind=TC.valgrind,
                valgrind_args=TC.valgrind_args,
                clamscan=TC.clamscan,
                signature=signature,
                testfile=bad_workbook,
            )
        )
        assert bad_output.ec == 2
        self.verify_output(
            bad_output.out,
            expected=[re.escape('{}: Can\'t allocate memory ERROR'.format(bad_workbook))],
            unexpected=['OLE2.Workbook.Stream.UNOFFICIAL FOUND'],
        )

        good_output = self.execute_command(
            command.format(
                valgrind=TC.valgrind,
                valgrind_args=TC.valgrind_args,
                clamscan=TC.clamscan,
                signature=signature,
                testfile=good_workbook,
            )
        )
        assert good_output.ec == 1
        self.verify_output(
            good_output.out,
            expected=[re.escape('{}: OLE2.Workbook.Stream.UNOFFICIAL FOUND'.format(good_workbook))],
        )
