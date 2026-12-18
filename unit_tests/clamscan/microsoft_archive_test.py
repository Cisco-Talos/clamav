# Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
# SPDX-License-Identifier: GPL-2.0-only

"""Exercise Microsoft archive extraction through the public scanner."""

import hashlib
import io
import struct
import sys
import zlib
from zipfile import ZIP_STORED, ZipFile

sys.path.append('../unit_tests')
import testcase

SMALL_CAB_PAYLOAD = b'ClamAV CAB fixture.\n'


class TC(testcase.TestCase):
    @classmethod
    def setUpClass(cls):
        super(TC, cls).setUpClass()
        cls.fixtures = (cls.path_source / 'libclamav_rust' / 'src' /
                        'format_parsers' / 'archive' / 'fixtures' / 'cab')

    def tearDown(self):
        super(TC, self).tearDown()
        self.verify_valgrind_log()

    @staticmethod
    def _cword(value):
        groups = [value & 0x7f]
        value >>= 7
        while value:
            groups.insert(0, (value & 0x7f) | 0x80)
            value >>= 7
        return bytes(groups)

    @staticmethod
    def _stored_cab(payload):
        name = b'stored-small.bin'
        record = (struct.pack('<IIHHHH', len(payload), 0, 0, 0, 0, 0x20)
                  + name + b'\0')
        data_offset = 36 + 8 + len(record)
        block = struct.pack('<IHH', 0, len(payload), len(payload)) + payload
        header = (b'MSCF\0\0\0\0'
                  + struct.pack('<IIII', data_offset + len(block), 0, 44, 0)
                  + struct.pack('<BBHHHHH', 3, 1, 1, 1, 0, 0, 0))
        return header + struct.pack('<IHH', data_offset, 1, 0) + record + block

    def _small_archive(self):
        archive = self.path_tmp / 'stored-small.cab'
        archive.write_bytes(self._stored_cab(SMALL_CAB_PAYLOAD))
        return archive

    @classmethod
    def _quantum_first_block(cls):
        cabinet = bytearray((cls.fixtures / 'quantum-multiframe.cab').read_bytes())
        data_offset = struct.unpack_from('<I', cabinet, 36)[0]
        compressed_size, uncompressed_size = struct.unpack_from(
            '<HH', cabinet, data_offset + 4)
        end = data_offset + 8 + compressed_size
        del cabinet[end:]
        # Adjust the CAB length, folder block count, and file size. The
        # retained first CFDATA block keeps its original checksum.
        struct.pack_into('<I', cabinet, 8, end)
        struct.pack_into('<H', cabinet, 40, 1)
        file_table = struct.unpack_from('<I', cabinet, 16)[0]
        struct.pack_into('<I', cabinet, file_table, uncompressed_size)
        return bytes(cabinet)

    @classmethod
    def _compressed_chm(cls, payload, indexed):
        """Build a benign CHM with one stored LZX block and both framings."""
        header = ((3 << 28) | (len(payload) << 4)).to_bytes(4, 'big')
        compressed = bytes([header[1], header[0], header[3], header[2]])
        compressed += struct.pack('<III', 1, 1, 1) + payload
        if len(payload) % 2:
            compressed += b'\0'
        control = struct.pack('<I4sIIIII', 28, b'LZXC', 2, 1, 1, 0, 0)
        framing = (struct.pack('<IIIIQQQ', 0, 1, 4, 40, len(payload),
                               len(compressed), 32768) + struct.pack('<I', 0)
                   if indexed else struct.pack('<Q', len(payload)))
        content_bytes = compressed + control + framing
        records = [
            (b'test.txt', 1, 0, len(payload)),
            (b'::DataSpace/Storage/MSCompressed/Content', 0, 0, len(compressed)),
            (b'::DataSpace/Storage/MSCompressed/ControlData', 0,
             len(compressed), len(control)),
            ((b'::DataSpace/Storage/MSCompressed/Transform/'
              b'{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable')
             if indexed else b'::DataSpace/Storage/MSCompressed/SpanInfo',
             0, len(compressed) + len(control), len(framing)),
        ]
        directory = 0xa0
        chunk = directory + 0x54
        content = chunk + 0x1000
        data = bytearray(content + len(content_bytes))
        data[:4] = b'ITSF'
        struct.pack_into('<II', data, 4, 3, 0x60)
        data[0x18:0x38] = bytes.fromhex(
            '10fd017caa7bd0119e0c00a0c922e6ec'
            '11fd017caa7bd0119e0c00a0c922e6ec')
        struct.pack_into('<QQQQQ', data, 0x38, 0x80, 0x18,
                         directory, content - directory, content)
        struct.pack_into('<Q', data, 0x88, len(data))
        data[directory:directory + 4] = b'ITSP'
        struct.pack_into('<II', data, directory + 4, 1, 0x54)
        struct.pack_into('<I', data, directory + 16, 0x1000)
        struct.pack_into('<III', data, directory + 32, 0, 0, 0)
        struct.pack_into('<I', data, directory + 44, 1)
        data[chunk:chunk + 4] = b'PMGL'
        struct.pack_into('<I', data, chunk + 4, 8)
        cursor = chunk + 20
        for name, section, offset, length in records:
            entry = (cls._cword(len(name)) + name + cls._cword(section)
                     + cls._cword(offset) + cls._cword(length))
            data[cursor:cursor + len(entry)] = entry
            cursor += len(entry)
        struct.pack_into('<H', data, chunk + 0x1000 - 2, len(records))
        data[content:] = content_bytes
        return data

    def test_chm_compressed_member_framings(self):
        # A complete LZX frame is also accepted by the previous libmspack
        # scanner for both layouts, giving this a compatibility baseline.
        payload = b'benign compressed CHM member'.ljust(32768, b'X')
        database = self.path_tmp / 'compressed-chm.hdb'
        database.write_text('{}:{}:Compressed-CHM\n'.format(
            hashlib.sha256(payload).hexdigest(), len(payload)))
        for indexed in (True, False):
            with self.subTest(reset_table=indexed):
                archive = self.path_tmp / ('indexed.chm' if indexed else 'sequential.chm')
                archive.write_bytes(self._compressed_chm(payload, indexed))
                command = '{valgrind} {valgrind_args} {clamscan} -d {database} {archive}'.format(
                    valgrind=self.valgrind, valgrind_args=self.valgrind_args,
                    clamscan=self.clamscan, database=database, archive=archive)
                output = self.execute_command(command)
                self.assertEqual(output.ec, 1, output.out + output.err)
                self.verify_output(output.out,
                                   expected=['Compressed-CHM.UNOFFICIAL FOUND'])

    def test_cab_compression_methods(self):
        small = SMALL_CAB_PAYLOAD
        large = bytes((index * 31 + (index // 97) * 17) % 251
                      for index in range(96 * 1024 + 137))
        first_block = large[:32 * 1024]
        database = self.path_tmp / 'microsoft-cab.hdb'
        database.write_text(
            '{}:{}:CAB-Small\n{}:{}:CAB-FirstBlock\n{}:{}:CAB-Large\n'.format(
                hashlib.sha256(small).hexdigest(), len(small),
                hashlib.sha256(first_block).hexdigest(), len(first_block),
                hashlib.sha256(large).hexdigest(), len(large)))

        first_archive = self.path_tmp / 'quantum-first-block.cab'
        first_archive.write_bytes(self._quantum_first_block())
        for archive, expected in [
            (self._small_archive(), 'CAB-Small'),
            (self.fixtures / 'mszip-multiblock.cab', 'CAB-Large'),
            (self.fixtures / 'lzx-multiblock.cab', 'CAB-Large'),
            (first_archive, 'CAB-FirstBlock'),
            (self.fixtures / 'quantum-multiframe.cab', 'CAB-Large'),
        ]:
            with self.subTest(archive=archive.name):
                command = '{valgrind} {valgrind_args} {clamscan} -d {database} {archive}'.format(
                    valgrind=self.valgrind, valgrind_args=self.valgrind_args,
                    clamscan=self.clamscan, database=database, archive=archive)
                output = self.execute_command(command)
                self.assertEqual(output.ec, 1, output.out + output.err)
                self.verify_output(output.out, expected=[expected + '.UNOFFICIAL FOUND'])

    def test_overlapping_cab_members_are_scanned(self):
        payload = b'first-prefix-' + b'second-member-test-content'
        second = payload[len(b'first-prefix-'):]
        files = [(b'first.txt', len(payload), 0),
                 (b'second.txt', len(second), len(b'first-prefix-'))]
        records = b''.join(struct.pack('<IIHHHH', length, offset, 0, 0, 0, 0x20)
                           + name + b'\0' for name, length, offset in files)
        data_offset = 36 + 8 + len(records)
        database = self.path_tmp / 'overlapping-members.hdb'
        database.write_text('{}:{}:Second-CAB-Member\n'.format(
            hashlib.sha256(second).hexdigest(), len(second)))
        compressor = zlib.compressobj(wbits=-15)
        compressed = b'CK' + compressor.compress(payload) + compressor.flush()
        for method, content in [(0, payload), (1, compressed)]:
            with self.subTest(compression=method):
                data = struct.pack('<IHH', 0, len(content), len(payload)) + content
                header = (b'MSCF\0\0\0\0' + struct.pack('<IIII', data_offset + len(data), 0, 44, 0)
                          + struct.pack('<BBHHHHH', 3, 1, 1, len(files), 0, 0, 0))
                archive = self.path_tmp / 'overlapping-members-{}.cab'.format(method)
                archive.write_bytes(header + struct.pack('<IHH', data_offset, 1, method) + records + data)
                command = '{valgrind} {valgrind_args} {clamscan} -d {database} {archive}'.format(
                    valgrind=self.valgrind, valgrind_args=self.valgrind_args,
                    clamscan=self.clamscan, database=database, archive=archive)
                output = self.execute_command(command)
                self.assertEqual(output.ec, 1, output.out + output.err)
                self.verify_output(output.out, expected=['Second-CAB-Member.UNOFFICIAL FOUND'])

    def test_chm_version_two_directory_header_length(self):
        payload = b'ordinary-chm-member-test-content'
        directory = 0xa0
        chunk = directory + 0x54
        content = chunk + 0x1000
        data = bytearray(content + len(payload))
        data[:4] = b'ITSF'
        struct.pack_into('<II', data, 4, 2, 0x58)
        data[0x18:0x38] = bytes.fromhex(
            '10fd017caa7bd0119e0c00a0c922e6ec'
            '11fd017caa7bd0119e0c00a0c922e6ec')
        struct.pack_into('<QQQQ', data, 0x38, 0x80, 0x18, directory, 0x54)
        struct.pack_into('<Q', data, 0x88, len(data))
        data[directory:directory + 4] = b'ITSP'
        struct.pack_into('<II', data, directory + 4, 1, 0x54)
        struct.pack_into('<I', data, directory + 16, 0x1000)
        struct.pack_into('<II', data, directory + 32, 0, 0)
        struct.pack_into('<I', data, directory + 44, 1)
        data[chunk:chunk + 4] = b'PMGL'
        struct.pack_into('<I', data, chunk + 4, 8)
        entry = bytes([8]) + b'test.txt' + bytes([0, 0, len(payload)])
        data[chunk + 20:chunk + 20 + len(entry)] = entry
        struct.pack_into('<H', data, chunk + 0x1000 - 2, 1)
        data[content:] = payload
        archive = self.path_tmp / 'version-two.chm'
        archive.write_bytes(data)
        database = self.path_tmp / 'version-two.hdb'
        database.write_text('{}:{}:CHM-Version-Two\n'.format(
            hashlib.sha256(payload).hexdigest(), len(payload)))
        command = '{valgrind} {valgrind_args} {clamscan} -d {database} {archive}'.format(
            valgrind=self.valgrind, valgrind_args=self.valgrind_args,
            clamscan=self.clamscan, database=database, archive=archive)
        output = self.execute_command(command)
        self.assertEqual(output.ec, 1, output.out + output.err)
        self.verify_output(output.out, expected=['CHM-Version-Two.UNOFFICIAL FOUND'])

    def test_cab_partial_member_is_scanned_at_file_size_limit(self):
        payload = b'bounded-cab-output-' + b'Z' * 4096
        prefix = payload[:512]
        name = b'large.txt'
        record = struct.pack('<IIHHHH', len(payload), 0, 0, 0, 0, 0x20) + name + b'\0'
        data_offset = 36 + 8 + len(record)
        compressor = zlib.compressobj(wbits=-15)
        compressed = b'CK' + compressor.compress(payload) + compressor.flush()
        block = struct.pack('<IHH', 0, len(compressed), len(payload)) + compressed
        header = (b'MSCF\0\0\0\0' + struct.pack('<IIII', data_offset + len(block), 0, 44, 0)
                  + struct.pack('<BBHHHHH', 3, 1, 1, 1, 0, 0, 0))
        archive = self.path_tmp / 'partial-member.cab'
        archive.write_bytes(header + struct.pack('<IHH', data_offset, 1, 1) + record + block)
        database = self.path_tmp / 'partial-member.hdb'
        database.write_text('{}:{}:CAB-Partial-Member\n'.format(
            hashlib.sha256(prefix).hexdigest(), len(prefix)))
        command = ('{valgrind} {valgrind_args} {clamscan} --max-filesize=512 '
                   '-d {database} {archive}').format(
                       valgrind=self.valgrind, valgrind_args=self.valgrind_args,
                       clamscan=self.clamscan, database=database, archive=archive)
        output = self.execute_command(command)
        self.assertEqual(output.ec, 1, output.out + output.err)
        self.verify_output(output.out, expected=['CAB-Partial-Member.UNOFFICIAL FOUND'])

    def test_leave_temps_retains_scanner_owned_member(self):
        payload = SMALL_CAB_PAYLOAD
        database = self.path_tmp / 'retained-member.hdb'
        database.write_text('{}:{}:Retained-CAB-Member\n'.format(
            hashlib.sha256(payload).hexdigest(), len(payload)))
        retained = self.path_tmp / 'retained'
        retained.mkdir()
        archive = self._small_archive()
        command = ('{valgrind} {valgrind_args} {clamscan} --leave-temps=yes '
                   '--tempdir={tempdir} -d {database} {archive}').format(
                       valgrind=self.valgrind, valgrind_args=self.valgrind_args,
                       clamscan=self.clamscan, tempdir=retained,
                       database=database, archive=archive)
        output = self.execute_command(command)
        self.assertEqual(output.ec, 1, output.out + output.err)
        self.verify_output(output.out, expected=['Retained-CAB-Member.UNOFFICIAL FOUND'])
        self.assertIn(payload, [path.read_bytes() for path in retained.rglob('*')
                                if path.is_file()])

    def test_scanned_member_temp_file_is_removed(self):
        payload = SMALL_CAB_PAYLOAD
        database = self.path_tmp / 'cleanup-member.hdb'
        database.write_text('{}:{}:CAB-Cleanup-Member\n'.format(
            hashlib.sha256(payload).hexdigest(), len(payload)))
        tempdir = self.path_tmp / 'cleanup-tempdir'
        tempdir.mkdir()
        archive = self._small_archive()
        command = ('{valgrind} {valgrind_args} {clamscan} --tempdir={tempdir} '
                   '-d {database} {archive}').format(
                       valgrind=self.valgrind, valgrind_args=self.valgrind_args,
                       clamscan=self.clamscan, tempdir=tempdir,
                       database=database, archive=archive)
        output = self.execute_command(command)
        self.assertEqual(output.ec, 1, output.out + output.err)
        self.verify_output(output.out, expected=['CAB-Cleanup-Member.UNOFFICIAL FOUND'])
        self.assertFalse([path for path in tempdir.rglob('*') if path.is_file()])

    def test_cab_member_metadata_signature(self):
        database = self.path_tmp / 'cab-member-name.cdb'
        database.write_text(
            'CAB-Member-Name:CL_TYPE_MSCAB:*:stored-small.bin:*:*:0:0:*:*\n')
        archive = self._small_archive()
        command = '{valgrind} {valgrind_args} {clamscan} -d {database} {archive}'.format(
            valgrind=self.valgrind, valgrind_args=self.valgrind_args,
            clamscan=self.clamscan, database=database, archive=archive)
        output = self.execute_command(command)
        self.assertEqual(output.ec, 1, output.out + output.err)
        self.verify_output(output.out, expected=['CAB-Member-Name.UNOFFICIAL FOUND'])

    def test_cab_sfx_member_is_scanned(self):
        payload = SMALL_CAB_PAYLOAD
        database = self.path_tmp / 'cab-sfx.hdb'
        database.write_text('{}:{}:CAB-SFX-Member\n'.format(
            hashlib.sha256(payload).hexdigest(), len(payload)))
        archive = self.path_tmp / 'cab-sfx.bin'
        archive.write_bytes(b'MZ' + b'\0' * 126 + self._stored_cab(payload))
        command = '{valgrind} {valgrind_args} {clamscan} -d {database} {archive}'.format(
            valgrind=self.valgrind, valgrind_args=self.valgrind_args,
            clamscan=self.clamscan, database=database, archive=archive)
        output = self.execute_command(command)
        self.assertEqual(output.ec, 1, output.out + output.err)
        self.verify_output(output.out, expected=['CAB-SFX-Member.UNOFFICIAL FOUND'])

    def test_nested_zip_member_is_scanned(self):
        payload = b'nested-cab-zip-member-content'
        compressed = io.BytesIO()
        with ZipFile(compressed, 'w', ZIP_STORED) as nested:
            nested.writestr('inner.txt', payload)
        member = compressed.getvalue()
        name = b'nested.zip'
        record = struct.pack('<IIHHHH', len(member), 0, 0, 0, 0, 0x20) + name + b'\0'
        data_offset = 36 + 8 + len(record)
        block = struct.pack('<IHH', 0, len(member), len(member)) + member
        header = (b'MSCF\0\0\0\0' + struct.pack('<IIII', data_offset + len(block), 0, 44, 0)
                  + struct.pack('<BBHHHHH', 3, 1, 1, 1, 0, 0, 0))
        archive = self.path_tmp / 'nested-zip.cab'
        archive.write_bytes(header + struct.pack('<IHH', data_offset, 1, 0) + record + block)
        database = self.path_tmp / 'nested-zip.hdb'
        database.write_text('{}:{}:Nested-ZIP-Member\n'.format(
            hashlib.sha256(payload).hexdigest(), len(payload)))
        command = '{valgrind} {valgrind_args} {clamscan} -d {database} {archive}'.format(
            valgrind=self.valgrind, valgrind_args=self.valgrind_args,
            clamscan=self.clamscan, database=database, archive=archive)
        output = self.execute_command(command)
        self.assertEqual(output.ec, 1, output.out + output.err)
        self.verify_output(output.out, expected=['Nested-ZIP-Member.UNOFFICIAL FOUND'])
