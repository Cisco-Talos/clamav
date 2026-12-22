# Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

"""Run clamscan tests for OLE objects embedded in PowerPoint Document streams."""

import struct
import sys
import zlib

sys.path.append('../unit_tests')
import testcase


SECTOR_SIZE = 4096
STREAM_SECTOR = 2
FREESECT = 0xFFFFFFFF
ENDOFCHAIN = 0xFFFFFFFE
FATSECT = 0xFFFFFFFD


def _directory_entry(name, entry_type, child=FREESECT, start=ENDOFCHAIN, size=0):
    encoded_name = (name.encode('utf-16-le') + b'\x00\x00')[:64].ljust(64, b'\x00')
    name_length = min(len(name) * 2 + 2, 64) if name else 0

    entry = encoded_name
    entry += struct.pack('<HBB', name_length, entry_type, 1)
    entry += struct.pack('<III', FREESECT, FREESECT, child)
    entry += b'\x00' * 36
    entry += struct.pack('<IQ', start, size)

    assert len(entry) == 128
    return entry


def _write_ole2(path, stream_name, stream):
    """Write a major-version-4 OLE2 file holding one stream of one sector."""
    assert len(stream) == SECTOR_SIZE

    fat = [FREESECT] * (SECTOR_SIZE // 4)
    fat[0] = FATSECT
    fat[1] = ENDOFCHAIN
    fat[STREAM_SECTOR] = ENDOFCHAIN

    directory = _directory_entry('Root Entry', 5, child=1)
    directory += _directory_entry(stream_name, 2, start=STREAM_SECTOR, size=SECTOR_SIZE)
    directory = directory.ljust(SECTOR_SIZE, b'\x00')

    header = b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1'
    header += b'\x00' * 16
    header += struct.pack('<HHHHH', 0x003E, 0x0004, 0xFFFE, 0x000C, 0x0006)
    header += b'\x00' * 6
    header += struct.pack('<IIIIIIIII', 1, 1, 1, 0, 0x1000, ENDOFCHAIN, 0, ENDOFCHAIN, 0)
    header += b''.join(struct.pack('<I', sector) for sector in [0] + [FREESECT] * 108)
    header = header.ljust(SECTOR_SIZE, b'\x00')

    path.write_bytes(header + b''.join(struct.pack('<I', value) for value in fat) + directory + stream)


def _ex_ole_obj_stg(data):
    """An ExOleObjStg atom (type 0x1011): decompressed size, then zlib data."""
    body = struct.pack('<I', len(data)) + zlib.compress(data)
    return struct.pack('<HHI', 0x0010, 0x1011, len(body)) + body


class TC(testcase.TestCase):
    def tearDown(self):
        super(TC, self).tearDown()
        self.verify_valgrind_log()

    def test_embedded_object_before_zero_length_atom(self):
        self.step_name('Test that an OLE object is scanned when a zero-length atom follows it')

        marker = b'CLAM_PPT_EMBEDDED_OBJECT_MARKER_' * 4
        signature = TC.path_tmp / 'ppt-embedded-object.ndb'
        signature.write_text('PPT.Embedded.Object:0:*:{}\n'.format(marker.hex()))

        atom = _ex_ole_obj_stg(marker)
        streams = {
            # The stream ends with zero padding, which reads as zero-length atoms.
            'ppt-zero-padding.ppt': atom.ljust(SECTOR_SIZE, b'\x00'),
            # A zero-length atom, then more records.
            'ppt-zero-length-atom.ppt': (atom + struct.pack('<HHI', 0, 0x03EA, 0)
                                         + _ex_ole_obj_stg(b'second object')).ljust(SECTOR_SIZE, b'\x00'),
            # An ExOleObjStg atom too short to hold its size field.
            'ppt-short-ole-atom.ppt': (atom + struct.pack('<HHI', 0x0010, 0x1011, 2)).ljust(SECTOR_SIZE, b'\x00'),
        }

        for name, stream in streams.items():
            with self.subTest(name=name):
                testfile = TC.path_tmp / name
                _write_ole2(testfile, 'PowerPoint Document', stream)

                command = '{valgrind} {valgrind_args} {clamscan} -d {signature} {testfile}'.format(
                    valgrind=TC.valgrind,
                    valgrind_args=TC.valgrind_args,
                    clamscan=TC.clamscan,
                    signature=signature,
                    testfile=testfile,
                )
                output = self.execute_command(command)

                assert output.ec == 1
                self.verify_output(
                    output.out,
                    expected=['{}: PPT.Embedded.Object.UNOFFICIAL FOUND'.format(name)],
                )
