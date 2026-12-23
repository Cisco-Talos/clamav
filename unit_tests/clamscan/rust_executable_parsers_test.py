# Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

"""
Run clamscan tests for the Rust executable parser migration.
"""

import gzip
import hashlib
import os
import shutil
import struct
import sys

sys.path.append('../unit_tests')
import testcase


def minimal_pe32(section_data):
    """Construct an inert PE used to exercise entrypoint and import inspection."""
    data = bytearray(0x200) + section_data
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3c, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<HH12xHH', data, 0x84, 0x14c, 1, 0xe0, 0x102)
    optional = 0x98
    struct.pack_into('<H', data, optional, 0x10b)
    struct.pack_into('<I', data, optional + 16, 0x1000)
    struct.pack_into('<III', data, optional + 28, 0x400000, 0x1000, 0x200)
    struct.pack_into('<II', data, optional + 56, 0x2000, 0x200)
    struct.pack_into('<H', data, optional + 68, 3)
    struct.pack_into('<I', data, optional + 92, 16)
    section = optional + 0xe0
    data[section:section + 8] = b'.text\0\0\0'
    struct.pack_into('<IIII12xI', data, section + 8, len(section_data), 0x1000,
                     len(section_data), 0x200, 0x60000020)
    return data


def version_string_entry(key, value):
    key = key.encode('utf-16le') + bytes(2)
    value = value.encode('utf-16le') + bytes(2)
    string_header = 6 + len(key)
    padding = bytes((-string_header) % 4)
    entry = struct.pack('<HHH', string_header + len(padding) + len(value), len(value) // 2, 1)
    entry += key + padding + value
    return entry + bytes((-len(entry)) % 4)


def pe_with_version_resource(unrelated_count=0, preceding_strings=0, pad_final=True):
    key = 'CompanyName'
    entries = b''.join(
        version_string_entry(f'Fixture{index:04d}', 'on')
        for index in range(preceding_strings)
    )
    last_entry = version_string_entry(key, 'ClamVersionFixture')
    declared_size = struct.unpack_from('<H', last_entry)[0]
    entries += last_entry if pad_final else last_entry[:declared_size]
    table = struct.pack('<HHH', 24 + len(entries), 0, 1)
    table += '040904b0'.encode('utf-16le') + bytes(2) + entries
    strings = struct.pack('<HHH', 36 + len(table), 0, 1)
    strings += 'StringFileInfo'.encode('utf-16le') + bytes(2) + table
    version = bytearray(0x5c)
    struct.pack_into('<HHH', version, 0, 0x5c + len(strings), 52, 0)
    version[6:0x26] = 'VS_VERSION_INFO'.encode('utf-16le') + bytes(2)
    struct.pack_into('<I', version, 0x28, 0xfeef04bd)
    version += strings

    type_offset = 16 + (unrelated_count + 1) * 8
    name_offset = type_offset + 24
    data_offset = name_offset + 24
    version_offset = data_offset + 16
    resources = bytearray(version_offset)
    struct.pack_into('<HH', resources, 12, unrelated_count, 1)
    for index in range(unrelated_count):
        struct.pack_into('<I', resources, 16 + index * 8, 0x80000000)
    struct.pack_into('<II', resources, 16 + unrelated_count * 8, 16, 0x80000000 | type_offset)
    struct.pack_into('<HII', resources, type_offset + 14, 1, 1, 0x80000000 | name_offset)
    struct.pack_into('<HII', resources, name_offset + 14, 1, 1033, data_offset)
    struct.pack_into('<II', resources, data_offset, 0x1000 + version_offset, len(version))
    resources += version

    section = resources + bytes((-len(resources)) % 0x200)
    pe = minimal_pe32(section)
    image_size = 0x1000 + ((len(section) + 0xfff) & ~0xfff)
    struct.pack_into('<I', pe, 0x98 + 56, image_size)
    struct.pack_into('<II', pe, 0x98 + 96 + 2 * 8, 0x1000, len(resources))
    return pe, key.encode('utf-16le') + bytes(2)


def minimal_elf64_with_ep_marker():
    marker = b'CLAMELF'
    entry_file_offset = 0x80
    base_virtual_address = 0x0040_0000
    data = bytearray(0x180)
    data[0:4] = b'\x7fELF'
    data[4] = 2  # ELFCLASS64
    data[5] = 1  # ELFDATA2LSB
    data[6] = 1  # EV_CURRENT
    data[16:18] = (2).to_bytes(2, 'little')  # ET_EXEC
    data[18:20] = (0x3e).to_bytes(2, 'little')  # EM_X86_64
    data[20:24] = (1).to_bytes(4, 'little')
    data[24:32] = (base_virtual_address + entry_file_offset).to_bytes(8, 'little')
    data[32:40] = (64).to_bytes(8, 'little')
    data[40:48] = (0x100).to_bytes(8, 'little')
    data[52:54] = (64).to_bytes(2, 'little')
    data[54:56] = (56).to_bytes(2, 'little')
    data[56:58] = (1).to_bytes(2, 'little')
    data[58:60] = (64).to_bytes(2, 'little')
    data[60:62] = (2).to_bytes(2, 'little')
    data[62:64] = (1).to_bytes(2, 'little')

    data[64:68] = (1).to_bytes(4, 'little')  # PT_LOAD
    data[68:72] = (5).to_bytes(4, 'little')  # PF_R | PF_X
    data[72:80] = (0).to_bytes(8, 'little')
    data[80:88] = base_virtual_address.to_bytes(8, 'little')
    data[96:104] = (0x180).to_bytes(8, 'little')
    data[104:112] = (0x180).to_bytes(8, 'little')
    data[112:120] = (0x1000).to_bytes(8, 'little')

    data[entry_file_offset:entry_file_offset + len(marker)] = marker
    shstr = b'\0.shstrtab\0'
    data[0xf0:0xf0 + len(shstr)] = shstr
    sh1 = 0x140
    data[sh1:sh1 + 4] = (1).to_bytes(4, 'little')
    data[sh1 + 4:sh1 + 8] = (3).to_bytes(4, 'little')  # SHT_STRTAB
    data[sh1 + 24:sh1 + 32] = (0xf0).to_bytes(8, 'little')
    data[sh1 + 32:sh1 + 40] = (len(shstr)).to_bytes(8, 'little')
    data[sh1 + 48:sh1 + 56] = (1).to_bytes(8, 'little')
    return bytes(data)


def minimal_macho64_with_ep_marker():
    marker = b'CLAMMACHO'
    image_base = 0x1_0000_0000
    entry_file_offset = 0x200
    data = bytearray(entry_file_offset + len(marker))
    data[0:4] = bytes.fromhex('cffaedfe')  # MH_CIGAM_64; little-endian fields follow.
    data[4:8] = (0x0100_0007).to_bytes(4, 'little')  # CPU_TYPE_X86_64
    data[8:12] = (3).to_bytes(4, 'little')
    data[12:16] = (2).to_bytes(4, 'little')  # MH_EXECUTE
    data[16:20] = (2).to_bytes(4, 'little')
    data[20:24] = (176).to_bytes(4, 'little')
    data[24:28] = (0).to_bytes(4, 'little')
    data[28:32] = (0).to_bytes(4, 'little')

    command_offset = 32
    data[command_offset:command_offset + 4] = (0x19).to_bytes(4, 'little')  # LC_SEGMENT_64
    data[command_offset + 4:command_offset + 8] = (152).to_bytes(4, 'little')
    data[command_offset + 8:command_offset + 14] = b'__TEXT'
    data[command_offset + 24:command_offset + 32] = image_base.to_bytes(8, 'little')
    data[command_offset + 32:command_offset + 40] = (0x1000).to_bytes(8, 'little')
    data[command_offset + 40:command_offset + 48] = (0).to_bytes(8, 'little')
    data[command_offset + 48:command_offset + 56] = len(data).to_bytes(8, 'little')
    data[command_offset + 56:command_offset + 60] = (7).to_bytes(4, 'little')
    data[command_offset + 60:command_offset + 64] = (5).to_bytes(4, 'little')
    data[command_offset + 64:command_offset + 68] = (1).to_bytes(4, 'little')

    section_offset = command_offset + 72
    data[section_offset:section_offset + 6] = b'__text'
    data[section_offset + 16:section_offset + 22] = b'__TEXT'
    data[section_offset + 32:section_offset + 40] = (
        image_base + entry_file_offset
    ).to_bytes(8, 'little')
    data[section_offset + 40:section_offset + 48] = len(marker).to_bytes(8, 'little')
    data[section_offset + 48:section_offset + 52] = entry_file_offset.to_bytes(4, 'little')
    data[section_offset + 52:section_offset + 56] = (0).to_bytes(4, 'little')

    command_offset += 152
    data[command_offset:command_offset + 4] = (0x8000_0028).to_bytes(4, 'little')  # LC_MAIN
    data[command_offset + 4:command_offset + 8] = (24).to_bytes(4, 'little')
    data[command_offset + 8:command_offset + 16] = entry_file_offset.to_bytes(8, 'little')
    data[command_offset + 16:command_offset + 24] = (0).to_bytes(8, 'little')
    data[entry_file_offset:entry_file_offset + len(marker)] = marker
    return bytes(data)


def minimal_universal_macho64_with_ep_marker():
    thin = minimal_macho64_with_ep_marker()
    fat_header_size = 8
    fat_arch_size = 20
    slice_offset = fat_header_size + fat_arch_size
    data = bytearray(slice_offset + len(thin))
    data[0:4] = (0xcafe_babe).to_bytes(4, 'big')
    data[4:8] = (1).to_bytes(4, 'big')
    data[8:12] = (0x0100_0007).to_bytes(4, 'big')  # CPU_TYPE_X86_64
    data[12:16] = (3).to_bytes(4, 'big')
    data[16:20] = slice_offset.to_bytes(4, 'big')
    data[20:24] = len(thin).to_bytes(4, 'big')
    data[24:28] = (2).to_bytes(4, 'big')
    data[slice_offset:] = thin
    return bytes(data)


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

        if (self.path_tmp / "TD").exists():
            shutil.rmtree(self.path_tmp / "TD")

        self.verify_valgrind_log()

    def test_rust_pe_parser_alert_parity_for_hdb_packer_fixtures(self):
        self.step_name('Rust PE parser preserves HDB alert parity for PE packer fixtures')

        fixture_names = [
            'clam-aspack.exe',
            'clam-fsg.exe',
            'clam-mew.exe',
            'clam-pespin.exe',
            'clam-petite.exe',
            'clam-upack.exe',
            'clam-upx.exe',
            'clam-wwpack.exe',
            'clam-yc.exe',
            'clam.ea05.exe',
            'clam.ea06.exe',
        ]
        fixture_dir = (
            TC.path_build
            / 'unit_tests'
            / 'input'
            / 'clamav_hdb_scanfiles'
        )
        testfiles = ' '.join([str(fixture_dir / name) for name in fixture_names])
        command = (
            '{valgrind} {valgrind_args} {clamscan} '
            '--debug --cvdcertsdir={certs} -d {path_db} {testfiles}'
        ).format(
            valgrind=TC.valgrind,
            valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan,
            certs=TC.path_source / 'certs',
            path_db=TC.path_build / 'unit_tests' / 'input' / 'clamav.hdb',
            testfiles=testfiles,
        )
        output = self.execute_command(command)

        assert output.ec == 1
        self.verify_output(
            output.out,
            expected=[
                f'{name}: ClamAV-Test-File.UNOFFICIAL FOUND'
                for name in fixture_names
            ] + ['Infected files: 11'],
        )
        self.verify_output(
            output.err,
            expected=[
                'cli_scanpe: using Rust executable parser',
            ],
        )

    def test_pe_section_hash_diagnostics_are_opt_in(self):
        self.step_name('Generate PE section hash diagnostics without an MDB signature database')

        section = b'PE section hash diagnostic fixture'.ljust(0x200, b'\0')
        sample = self.path_tmp / 'pe-section-diagnostic.exe'
        sample.write_bytes(minimal_pe32(section))
        entry = f'MDB: {len(section)}:{hashlib.md5(section).hexdigest()}'
        command = (
            '{valgrind} {valgrind_args} {clamscan} '
            '--debug {gen_mdb} --cvdcertsdir={certs} -d {path_db} {sample}'
        ).format(
            valgrind=TC.valgrind,
            valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan,
            certs=TC.path_source / 'certs',
            path_db=TC.path_build / 'unit_tests' / 'input' / 'clamav.hdb',
            sample=sample,
            gen_mdb='{gen_mdb}',
        )

        output = self.execute_command(command.format(gen_mdb=''))
        assert output.ec == 0
        self.verify_output(output.err, unexpected=[entry])

        output = self.execute_command(command.format(gen_mdb='--gen-mdb'))
        assert output.ec == 0
        self.verify_output(output.err, expected=[entry])

    def test_pe_unpacking_ignores_a_section_entirely_past_eof(self):
        self.step_name('An absent final section does not suppress WWPack extraction')
        fixture = TC.path_build / 'unit_tests' / 'input' / 'clamav_hdb_scanfiles' / 'clam-wwpack.exe'
        data = bytearray(fixture.read_bytes())
        pe_offset = int.from_bytes(data[0x3c:0x40], 'little')
        section_count = int.from_bytes(data[pe_offset + 6:pe_offset + 8], 'little')
        optional_size = int.from_bytes(data[pe_offset + 20:pe_offset + 22], 'little')
        extra_section = pe_offset + 24 + optional_size + section_count * 40
        assert not any(data[extra_section:extra_section + 40])
        last_rva = int.from_bytes(data[extra_section - 28:extra_section - 24], 'little')
        data[pe_offset + 6:pe_offset + 8] = (section_count + 1).to_bytes(2, 'little')
        data[extra_section:extra_section + 8] = b'.missing'
        data[extra_section + 8:extra_section + 12] = (0x1000).to_bytes(4, 'little')
        data[extra_section + 12:extra_section + 16] = (last_rva + 0x1000).to_bytes(4, 'little')
        data[extra_section + 16:extra_section + 20] = (0x200).to_bytes(4, 'little')
        beyond_eof = ((len(data) + 0x1ff) // 0x200 + 1) * 0x200
        data[extra_section + 20:extra_section + 24] = beyond_eof.to_bytes(4, 'little')

        tempdir = self.path_tmp / 'TD'
        tempdir.mkdir()
        sample = tempdir / 'wwpack-missing-section.exe'
        sample.write_bytes(data)
        command = (
            '{valgrind} {valgrind_args} {clamscan} '
            '--cvdcertsdir={certs} -d {path_db} {sample}'
        ).format(
            valgrind=TC.valgrind,
            valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan,
            certs=TC.path_source / 'certs',
            path_db=TC.path_build / 'unit_tests' / 'input' / 'clamav.hdb',
            sample=sample,
        )
        output = self.execute_command(command)

        assert output.ec == 1
        self.verify_output(output.out, expected=['wwpack-missing-section.exe: ClamAV-Test-File.UNOFFICIAL FOUND'])

    def test_rust_pe_parser_detects_packed_fixture_and_emits_metadata(self):
        self.step_name('Rust PE parser scans UPX child and emits ClamAV PE metadata')

        tempdir = self.path_tmp / "TD"
        if not os.path.isdir(tempdir):
            os.makedirs(tempdir)

        testfile = (
            TC.path_build
            / 'unit_tests'
            / 'input'
            / 'clamav_hdb_scanfiles'
            / 'clam-upx.exe'
        )
        command = (
            '{valgrind} {valgrind_args} {clamscan} '
            '--debug --gen-json --leave-temps --tempdir={tempdir} '
            '--cvdcertsdir={certs} -d {path_db} {testfile}'
        ).format(
            valgrind=TC.valgrind,
            valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan,
            tempdir=tempdir,
            certs=TC.path_source / 'certs',
            path_db=TC.path_build / 'unit_tests' / 'input' / 'clamav.hdb',
            testfile=testfile,
        )
        output = self.execute_command(command)

        assert output.ec == 1
        self.verify_output(
            output.out,
            expected=[
                'clam-upx.exe: ClamAV-Test-File.UNOFFICIAL FOUND',
                'Infected files: 1',
            ],
        )
        self.verify_output(
            output.err,
            expected=[
                'cli_scanpe: using Rust executable parser',
                'Rust PE parser found 3 sections',
                'FP SIGNATURE: 71e7b604d18aefd839e51a39c88df8383bb4c071dc31f87f00a2b5df580d4495:544:ClamAV-Test-File.UNOFFICIAL',
            ],
        )
        self.verify_metadata_json(
            tempdir,
            expected=[
                '"PE":\\{',
                '"Type":"EXE"',
                '"ArchType":"80386"',
                '"NumberOfSections":3',
                '"MajorSubsystemVersion":[0-9]+',
                '"MinorSubsystemVersion":[0-9]+',
                '"ImportTable":\\[',
                '"Packer":"UPX"',
                '"Sections":\\[',
                '"FileName":"upx-unpacked-1.exe"',
                '"FileSize":20480',
            ],
        )

    def test_rust_pe_heuristic_respects_scan_and_dconf_switches(self):
        self.step_name('Rust PE parser preserves the Parite heuristic and its controls')
        section = bytearray(4096)
        section[0] = 0xc3  # Return immediately if interpreted as an entrypoint.
        marker = b'GetProcAddress\0'
        section[16:16 + len(marker)] = marker
        struct.pack_into('<IIIIII', section, 16 + len(marker),
                         0x505a4f, 0, 0xffffb, 0, 0xb8, 0)
        sample = self.path_tmp / 'parite-heuristic.exe'
        sample.write_bytes(minimal_pe32(section))
        config = self.path_tmp / 'pe.cfg'
        config.write_text('PE:0x20\n', encoding='ascii')  # UPX is still enabled.
        command = (
            f'{TC.valgrind} {TC.valgrind_args} {TC.clamscan} '
            f'--cvdcertsdir="{TC.path_source / "certs"}" '
            f'-d "{TC.path_build / "unit_tests" / "input" / "clamav.hdb"}"'
        )
        enabled = self.execute_command(f'{command} "{sample}"')
        assert enabled.ec == 1
        self.verify_output(enabled.out, expected=['Heuristics.W32.Parite.B FOUND'])
        no_heuristics = self.execute_command(f'{command} --heuristic-alerts=no "{sample}"')
        assert no_heuristics.ec == 0
        no_parite = self.execute_command(f'{command} -d "{config}" "{sample}"')
        assert no_parite.ec == 0

    def test_rust_pe_unpacker_respects_dconf_and_scan_size(self):
        self.step_name('Rust UPX honors its feature bit and preflight scan limits')
        inputs = TC.path_build / 'unit_tests' / 'input'
        fixture = inputs / 'clamav_hdb_scanfiles' / 'clam-upx.exe'
        command = (
            f'{TC.valgrind} {TC.valgrind_args} {TC.clamscan} --debug '
            f'--cvdcertsdir="{TC.path_source / "certs"}" -d "{inputs / "clamav.hdb"}"'
        )
        config = self.path_tmp / 'pe.cfg'
        config.write_text('PE:0x40\n', encoding='ascii')  # FSG enabled, UPX disabled.
        disabled = self.execute_command(f'{command} -d "{config}" "{fixture}"')
        assert disabled.ec == 0
        scan_budget = fixture.stat().st_size + 1024
        limited = self.execute_command(
            f'{command} --max-scansize={scan_budget} --alert-exceeds-max=yes "{fixture}"'
        )
        assert limited.ec == 1
        self.verify_output(limited.out, expected=['Heuristics.Limits.Exceeded.MaxScanSize FOUND'])
        self.verify_output(limited.err, expected=['executable unpacker: scansize exceeded'])

    def test_rust_executable_parsers_report_configured_broken_headers(self):
        self.step_name('Rust executable parsers preserve the broken-executable heuristic')

        pe = minimal_pe32(bytearray(0x200))
        struct.pack_into('<I', pe, 0x98 + 32, 0x400)
        elf = bytearray(minimal_elf64_with_ep_marker())
        elf[4] = 3
        macho = bytearray(minimal_macho64_with_ep_marker())
        struct.pack_into('<I', macho, 16, 0)
        command = (
            f'{TC.valgrind} {TC.valgrind_args} {TC.clamscan} '
            f'--cvdcertsdir="{TC.path_source / "certs"}" '
            f'-d "{TC.path_build / "unit_tests" / "input" / "clamav.hdb"}"'
        )
        for name, data in [('broken-pe.exe', pe), ('broken-elf', elf), ('broken-macho', macho)]:
            sample = self.path_tmp / name
            sample.write_bytes(data)
            enabled = self.execute_command(f'{command} --alert-broken=yes "{sample}"')
            assert enabled.ec == 1, (name, enabled.out, enabled.err)
            self.verify_output(enabled.out, expected=['Heuristics.Broken.Executable FOUND'])
            disabled = self.execute_command(f'{command} --alert-broken=no "{sample}"')
            assert disabled.ec == 0, (name, disabled.out, disabled.err)

    def test_rust_pe_parser_preserves_pe_allmatch_fixture_parity(self):
        self.step_name('Rust PE parser preserves PE allmatch fixture parity')

        test_path = TC.path_source / 'unit_tests' / 'input' / 'pe_allmatch'
        test_exe = test_path / 'test.exe'
        command = (
            '{valgrind} {valgrind_args} {clamscan} '
            '--debug '
            '-d {alerting_dbs} '
            '-d {weak_dbs} '
            '-d {broken_dbs} '
            '-d {block_cert_dbs} '
            '--allmatch --bytecode-unsigned {testfile}'
        ).format(
            valgrind=TC.valgrind,
            valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan,
            alerting_dbs=test_path / 'alert-sigs',
            block_cert_dbs=test_path / 'block-cert-sigs',
            weak_dbs=test_path / 'weak-sigs',
            broken_dbs=test_path / 'broken-sigs',
            testfile=test_exe,
        )
        output = self.execute_command(command)

        assert output.ec == 1
        expected_results = [
            '{sig} FOUND'.format(sig=f.stem)
            for f in (test_path / 'alert-sigs').iterdir()
        ]
        expected_results += [
            '{sig} FOUND'.format(sig=f.stem)
            for f in (test_path / 'block-cert-sigs').iterdir()
        ]
        unexpected_results = [
            '{sig} FOUND'.format(sig=f.stem)
            for f in (test_path / 'broken-sigs').iterdir()
        ]
        self.verify_output(
            output.out,
            expected=expected_results,
            unexpected=unexpected_results,
        )
        self.verify_output(
            output.err,
            expected=[
                'cli_scanpe: using Rust executable parser',
            ],
        )

    def test_rust_pe_parser_preserves_installshield_overlay_fixture_parity(self):
        self.step_name('Rust PE parser preserves InstallShield overlay fixture parity')

        fixture_dir = (
            TC.path_build
            / 'unit_tests'
            / 'input'
            / 'clamav_hdb_scanfiles'
        )
        testfiles = ' '.join([
            str(fixture_dir / 'clam_IScab_ext.exe'),
            str(fixture_dir / 'clam_IScab_int.exe'),
            str(fixture_dir / 'clam_ISmsi_ext.exe'),
            str(fixture_dir / 'clam_ISmsi_int.exe'),
        ])
        (TC.path_tmp / 'Clam-VI.ldb').write_text(
            'Clam-VI-Test:Target;Engine:52-255,Target:1;(0&1);'
            'VI:43006f006d00700061006e0079004e0061006d0065000000000063006f006d00700061006e007900;'
            'VI:500072006f0064007500630074004e0061006d0065000000000063006c0061006d00\n'
        )
        command = (
            '{valgrind} {valgrind_args} {clamscan} '
            '--debug -d {path_db} {testfiles}'
        ).format(
            valgrind=TC.valgrind,
            valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan,
            path_db=TC.path_tmp / 'Clam-VI.ldb',
            testfiles=testfiles,
        )
        output = self.execute_command(command)

        assert output.ec == 1
        self.verify_output(
            output.out,
            expected=[
                'clam_ISmsi_ext.exe: Clam-VI-Test:Target.UNOFFICIAL FOUND',
                'clam_ISmsi_int.exe: Clam-VI-Test:Target.UNOFFICIAL FOUND',
                'Infected files: 2',
            ],
        )
        self.verify_output(
            output.err,
            expected=[
                'cli_scanpe: using Rust executable parser',
            ],
        )

    def test_vi_signatures_ignore_unrelated_resource_inventory_limit(self):
        self.step_name('VI signatures see version resources after the general inventory is full')
        self.assert_vi_signature_matches(*pe_with_version_resource(unrelated_count=512))

    def test_vi_signatures_reach_keys_after_512_strings(self):
        self.step_name('VI signatures match keys beyond the first 512 version strings')
        self.assert_vi_signature_matches(*pe_with_version_resource(preceding_strings=512))

    def test_vi_signatures_match_an_unpadded_final_string(self):
        self.step_name('VI matches a final string without trailing alignment padding')
        self.assert_vi_signature_matches(*pe_with_version_resource(preceding_strings=1, pad_final=False))

    def assert_vi_signature_matches(self, pe, key):
        sample = self.path_tmp / 'vi-after-inventory.exe'
        database = self.path_tmp / 'vi-after-inventory.ldb'
        sample.write_bytes(pe)
        database.write_text(f'Rust.VI.ResourceBudget;Engine:52-255,Target:1;0;VI:{key.hex()}\n')
        command = (
            '{valgrind} {valgrind_args} {clamscan} --cvdcertsdir={certs} -d {database} {sample}'
        ).format(
            valgrind=TC.valgrind,
            valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan,
            certs=TC.path_source / 'certs',
            database=database,
            sample=sample,
        )
        output = self.execute_command(command)

        assert output.ec == 1
        self.verify_output(output.out, expected=['vi-after-inventory.exe: Rust.VI.ResourceBudget.UNOFFICIAL FOUND'])

    def test_rust_elf_parser_emits_metadata_and_supports_ep_signatures(self):
        self.step_name('Rust ELF parser emits metadata and supports EP-relative signatures')

        tempdir = self.path_tmp / "TD"
        if not os.path.isdir(tempdir):
            os.makedirs(tempdir)

        testfile = self.path_tmp / 'minimal-rust.elf'
        testfile.write_bytes(minimal_elf64_with_ep_marker())
        sigfile = self.path_tmp / 'rust-elf-ep.ldb'
        sigfile.write_text(
            'Rust.ELF.EP;Engine:52-255,Target:6;0;EP+0:434c414d454c46\n'
        )
        command = (
            '{valgrind} {valgrind_args} {clamscan} '
            '--debug --gen-json --leave-temps --tempdir={tempdir} '
            '--cvdcertsdir={certs} -d {path_db} {testfile}'
        ).format(
            valgrind=TC.valgrind,
            valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan,
            tempdir=tempdir,
            certs=TC.path_source / 'certs',
            path_db=sigfile,
            testfile=testfile,
        )
        output = self.execute_command(command)

        assert output.ec == 1
        self.verify_output(
            output.out,
            expected=[
                'minimal-rust.elf: Rust.ELF.EP.UNOFFICIAL FOUND',
                'Infected files: 1',
            ],
        )
        self.verify_output(
            output.err,
            expected=[
                'cli_scanelf: using Rust executable parser',
                'Rust ELF parser found 2 sections',
            ],
            unexpected=[
                'Failed to successfully parse the executable header',
            ],
        )
        self.verify_metadata_json(
            tempdir,
            expected=[
                '"FileType":"CL_TYPE_ELF"',
                '"ELF":\\{',
                '"Class":"ELF64"',
                '"Machine":"AMD x86-64"',
                '"EntryPoint":"0x400080"',
                '"NumberOfProgramHeaders":1',
                '"NumberOfSections":2',
                '"Name":".shstrtab"',
            ],
        )

    def test_import_signature_does_not_match_a_prefix_at_the_descriptor_limit(self):
        self.step_name('An incomplete import table cannot match an import hash signature')
        descriptor_count = 1025
        directory_size = (descriptor_count + 1) * 20
        section = bytearray((directory_size + 0x200 + 0x1ff) & ~0x1ff)
        library = directory_size
        thunk = library + 0x10
        function = thunk + 8
        section[library:library + 9] = b'demo.dll\0'
        struct.pack_into('<I', section, thunk, 0x1000 + function)
        section[function + 2:function + 7] = b'Func\0'
        for index in range(descriptor_count):
            struct.pack_into('<IIIII', section, index * 20, 0x1000 + thunk,
                             0, 0, 0x1000 + library, 0x1000 + thunk)
        sample = self.path_tmp / 'imports-over-limit.exe'
        database = self.path_tmp / 'imports-over-limit.imp'
        normalized = b','.join([b'demo.func'] * 1024)
        digest = hashlib.md5(normalized).hexdigest()
        database.write_text(f'{digest}:{len(normalized)}:IncompleteImportTable\n')
        for entries, expected in ((1024, 1), (1025, 0)):
            pe = minimal_pe32(section)
            struct.pack_into('<I', pe, 0x98 + 56, 0x1000 + ((len(section) + 0xfff) & ~0xfff))
            struct.pack_into('<II', pe, 0x98 + 104, 0x1000, (entries + 1) * 20)
            sample.write_bytes(pe)
            command = (
                '{valgrind} {valgrind_args} {clamscan} --cvdcertsdir={certs} -d {database} {sample}'
            ).format(
                valgrind=TC.valgrind, valgrind_args=TC.valgrind_args,
                clamscan=TC.clamscan, certs=TC.path_source / 'certs',
                database=database, sample=sample,
            )
            output = self.execute_command(command)
            assert output.ec == expected, output.out

    def test_import_signature_preserves_function_name_validation(self):
        self.step_name('Import signatures distinguish malformed function and DLL names')
        database = self.path_tmp / 'import-name-validation.imp'
        sample = self.path_tmp / 'import-name-validation.exe'
        streams = (b'demo.exitprocess', b'demo.symbol_1.a', b'demo.')
        database.write_text(''.join(
            f'{hashlib.md5(stream).hexdigest()}:{len(stream)}:ImportNameFixture{index}\n'
            for index, stream in enumerate(streams)
        ))
        command = (
            '{valgrind} {valgrind_args} {clamscan} --cvdcertsdir={certs} -d {database} {sample}'
        ).format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan, certs=TC.path_source / 'certs',
            database=database, sample=sample,
        )
        for dll, function, expected in (
            (b'Demo.dll', b'ExitProcess', 1),
            (b'Demo.dll', b'ExitProcess ', 0),
            (b'Demo.dll', b'ExitProcess@4', 0),
            (b'Demo.dll', b'ExitProcess\xff', 0),
            (b'Demo.dll', b'Symbol_1.A', 1),
            (b'Demo.dll', b'', 1),
            (b'Demo.dll.backup', b'ExitProcess', 1),
            (b'Demo ', b'ExitProcess', 0),
        ):
            with self.subTest(dll=dll, function=function):
                section = bytearray(0x200)
                section[0x80:0x80 + len(dll)] = dll
                struct.pack_into('<II', section, 0xa0, 0x10b0, 0)
                section[0xb2:0xb2 + len(function)] = function
                struct.pack_into('<IIIII', section, 0, 0x10a0, 0, 0, 0x1080, 0x10a0)
                pe = minimal_pe32(section)
                struct.pack_into('<II', pe, 0x98 + 104, 0x1000, 40)
                sample.write_bytes(pe)
                output = self.execute_command(command)
                assert output.ec == expected, output.out

    def test_import_signature_requires_readable_dll_descriptors(self):
        self.step_name('Malformed DLL descriptors cannot match a partial import digest')
        section = bytearray(0x200)
        section[0x80:0x89] = b'demo.dll\0'
        struct.pack_into('<II', section, 0xa0, 0x10b0, 0)
        section[0xb2:0xb7] = b'Func\0'
        struct.pack_into('<IIIII', section, 0, 0x10a0, 0, 0, 0x1080, 0x10a0)
        database = self.path_tmp / 'unreadable-imports.imp'
        sample = self.path_tmp / 'unreadable-imports.exe'
        normalized = b'demo.func'
        digest = hashlib.md5(normalized).hexdigest()
        database.write_text(f'{digest}:{len(normalized)}:PartialImportFixture\n')
        command = (
            '{valgrind} {valgrind_args} {clamscan} --cvdcertsdir={certs} -d {database} {sample}'
        ).format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan, certs=TC.path_source / 'certs',
            database=database, sample=sample,
        )
        for name, thunk, expected in ((0, 0, 1), (0xdead0000, 0x10a0, 0),
                                      (0x1080, 0xdead0000, 0)):
            with self.subTest(name=name, thunk=thunk):
                struct.pack_into('<IIIII', section, 20, thunk, 0, 0, name, thunk)
                pe = minimal_pe32(section)
                struct.pack_into('<II', pe, 0x98 + 104, 0x1000, 60)
                sample.write_bytes(pe)
                output = self.execute_command(command)
                assert output.ec == expected, output.out

    def test_elf_entrypoint_in_virtual_tail_does_not_match_ep_signature(self):
        self.step_name('ELF EP signatures require a file-backed entrypoint')
        sample = self.path_tmp / 'elf-virtual-tail.elf'
        database = self.path_tmp / 'elf-virtual-tail.ldb'
        data = bytearray(minimal_elf64_with_ep_marker())
        struct.pack_into('<Q', data, 96, 0x80)
        sample.write_bytes(data)
        database.write_text('UnmappedElfEP;Engine:52-255,Target:6;0;EP+0:434c414d454c46\n')
        command = (
            '{valgrind} {valgrind_args} {clamscan} --cvdcertsdir={certs} -d {database} {sample}'
        ).format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan, certs=TC.path_source / 'certs',
            database=database, sample=sample,
        )
        output = self.execute_command(command)
        assert output.ec == 0, output.out

    def test_relative_signatures_require_mapped_entrypoints(self):
        self.step_name('Unmapped executable entrypoints do not match EP-relative signatures')
        database = self.path_tmp / 'entrypoint.ldb'
        marker = b'TestMarkerAtRelativeEntrypoint'
        database.write_text(
            f'Rust.PE.RealEP;Engine:52-255,Target:1;0;EP+80:{marker.hex()}\n'
            f'Rust.MachO.RealEP;Engine:52-255,Target:9;0;EP+256:{marker.hex()}\n'
        )

        for extension, entrypoint, expected in (
            ('exe', 0, 1),
            ('exe', 0x1300, 0),
            ('exe', 0x2800, 0),
            ('macho', 0, 1),
            ('macho', 0x11000, 0),
        ):
            with self.subTest(extension=extension, entrypoint=entrypoint):
                if extension == 'exe':
                    data = minimal_pe32(bytes(0x200))
                    struct.pack_into('<I', data, 0x98 + 16, entrypoint)
                    data[0x50:0x50 + len(marker)] = marker
                    if entrypoint == 0x2800:
                        data.extend(bytes(0x3000 - len(data)))
                        start = entrypoint + 80
                        data[start:start + len(marker)] = marker
                else:
                    data = bytearray(minimal_macho64_with_ep_marker())
                    struct.pack_into('<Q', data, 32 + 152 + 8, entrypoint)
                    data[0x100:0x100 + len(marker)] = marker

                sample = self.path_tmp / f'entrypoint-{entrypoint:x}.{extension}'
                sample.write_bytes(data)
                command = (
                    '{valgrind} {valgrind_args} {clamscan} --alert-broken=no '
                    '--cvdcertsdir={certs} -d {database} {sample}'
                ).format(
                    valgrind=TC.valgrind,
                    valgrind_args=TC.valgrind_args,
                    clamscan=TC.clamscan,
                    certs=TC.path_source / 'certs',
                    database=database,
                    sample=sample,
                )
                output = self.execute_command(command)
                assert output.ec == expected, output.out

    def test_pe_and_elf_scan_only_extracted_children(self):
        self.step_name('Rejected embedded ranges remain diagnostic records in PE and ELF scans')
        database = self.path_tmp / 'embedded-child.ndb'
        marker = b'This inert signature should not match any test fixture'
        database.write_text(f'Rust.Embedded.NoMatch:0:*:{marker.hex()}\n')
        for complete in (False, True):
            payload = b'%PDF-1.7\n' + b'Benign fixture content.\n' * 8
            if complete:
                payload += b'%%EOF\n'
            pe = minimal_pe32(bytes(0x200)) + payload
            elf = bytearray(minimal_elf64_with_ep_marker())
            elf.extend(bytes(0x200 - len(elf)))
            struct.pack_into('<H', elf, 60, 3)
            struct.pack_into('<IIQQQQIIQQ', elf, 0x180, 0, 1, 0, 0, 0x200, len(payload), 0, 0, 1, 0)
            elf += payload

            for extension, data, offset in (('exe', pe, 0x400), ('elf', elf, 0x200)):
                with self.subTest(extension=extension, complete=complete):
                    sample = self.path_tmp / f'embedded-{complete}.{extension}'
                    sample.write_bytes(data)
                    command = (
                        '{valgrind} {valgrind_args} {clamscan} --debug '
                        '--cvdcertsdir={certs} -d {database} {sample}'
                    ).format(
                        valgrind=TC.valgrind,
                        valgrind_args=TC.valgrind_args,
                        clamscan=TC.clamscan,
                        certs=TC.path_source / 'certs',
                        database=database,
                        sample=sample,
                    )
                    output = self.execute_command(command)
                    assert output.ec == 0
                    trace = rf'cli_magic_scan_nested_fmap_type: \[{offset}, \+{len(payload)}\)'
                    if complete:
                        self.verify_output(output.err, expected=[trace])
                    else:
                        self.verify_output(output.err, unexpected=[trace])

    def test_macho_universal_recognizes_non_macho_child_bytes(self):
        self.step_name('A bounded universal range can contain a recursively scanned gzip member')
        marker = b'Inert payload inside a universal Mach-O gzip slice'
        payload = gzip.compress(marker, mtime=0)
        offset = 0x100
        fat = bytearray(offset)
        struct.pack_into('>IIIIIII', fat, 0, 0xcafebabe, 1, 0x01000007, 3, offset, len(payload), 2)
        fat += payload
        sample = self.path_tmp / 'universal-gzip.macho'
        signature = self.path_tmp / 'universal-gzip.ndb'
        sample.write_bytes(fat)
        signature.write_text(f'Rust.MachO.Universal.Gzip:0:*:{marker.hex()}\n')
        command = (
            '{valgrind} {valgrind_args} {clamscan} --debug '
            '--cvdcertsdir={certs} -d {signature} {sample}'
        ).format(
            valgrind=TC.valgrind,
            valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan,
            certs=TC.path_source / 'certs',
            signature=signature,
            sample=sample,
        )
        output = self.execute_command(command)

        assert output.ec == 1
        self.verify_output(output.out, expected=['universal-gzip.macho: Rust.MachO.Universal.Gzip.UNOFFICIAL FOUND'])
        self.verify_output(output.err, expected=['Rust Mach-O parser found 0 files and 1 universal slice children'])

    def test_rust_macho_parser_emits_metadata_and_supports_ep_signatures(self):
        self.step_name('Rust Mach-O parser emits metadata and supports EP-relative signatures')

        tempdir = self.path_tmp / "TD"
        if not os.path.isdir(tempdir):
            os.makedirs(tempdir)

        testfile = self.path_tmp / 'minimal-rust.macho'
        testfile.write_bytes(minimal_macho64_with_ep_marker())
        sigfile = self.path_tmp / 'rust-macho-ep.ldb'
        sigfile.write_text(
            'Rust.MachO.EP;Engine:52-255,Target:9;0&1;'
            'EP+0:434c414d4d4143484f;S0+0:434c414d4d4143484f\n'
        )
        command = (
            '{valgrind} {valgrind_args} {clamscan} '
            '--debug --gen-json --leave-temps --tempdir={tempdir} '
            '--cvdcertsdir={certs} -d {path_db} {testfile}'
        ).format(
            valgrind=TC.valgrind,
            valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan,
            tempdir=tempdir,
            certs=TC.path_source / 'certs',
            path_db=sigfile,
            testfile=testfile,
        )
        output = self.execute_command(command)

        assert output.ec == 1
        self.verify_output(
            output.out,
            expected=[
                'minimal-rust.macho: Rust.MachO.EP.UNOFFICIAL FOUND',
                'Infected files: 1',
            ],
        )
        self.verify_output(
            output.err,
            expected=[
                'cli_scanmacho: using Rust executable parser',
                'Rust Mach-O parser found 1 files',
            ],
            unexpected=[
                'Failed to successfully parse the executable header',
            ],
        )
        self.verify_metadata_json(
            tempdir,
            expected=[
                '"FileType":"CL_TYPE_MACHO"',
                '"MachO":\\{',
                '"Universal":false',
                '"FileCount":1',
                '"Class":"MachO64"',
                '"Endian":"little"',
                '"CpuType":"x86_64"',
                '"FileType":"Executable"',
                '"EntryPoint":"0x200"',
            ],
        )

    def test_rust_macho_universal_parser_extracts_slice_for_ep_signatures(self):
        self.step_name('Rust universal Mach-O parser extracts slices for EP signatures')

        tempdir = self.path_tmp / "TD"
        if not os.path.isdir(tempdir):
            os.makedirs(tempdir)

        testfile = self.path_tmp / 'minimal-rust-universal.macho'
        testfile.write_bytes(minimal_universal_macho64_with_ep_marker())
        sigfile = self.path_tmp / 'rust-macho-universal-ep.ldb'
        sigfile.write_text(
            'Rust.MachO.Universal.EP;Engine:52-255,Target:9;0;EP+0:434c414d4d4143484f\n'
        )
        command = (
            '{valgrind} {valgrind_args} {clamscan} '
            '--debug --gen-json --leave-temps --tempdir={tempdir} '
            '--cvdcertsdir={certs} -d {path_db} {testfile}'
        ).format(
            valgrind=TC.valgrind,
            valgrind_args=TC.valgrind_args,
            clamscan=TC.clamscan,
            tempdir=tempdir,
            certs=TC.path_source / 'certs',
            path_db=sigfile,
            testfile=testfile,
        )
        output = self.execute_command(command)

        assert output.ec == 1
        self.verify_output(
            output.out,
            expected=[
                'minimal-rust-universal.macho: Rust.MachO.Universal.EP.UNOFFICIAL FOUND',
                'Infected files: 1',
            ],
        )
        self.verify_output(
            output.err,
            expected=[
                'cli_scanmacho_unibin: using Rust executable parser',
                'cli_scanmacho: using Rust executable parser',
                'Rust Mach-O parser found 1 files and 1 universal slice children',
            ],
            unexpected=[
                'Failed to successfully parse the executable header',
            ],
        )
        self.verify_metadata_json(
            tempdir,
            expected=[
                '"FileType":"CL_TYPE_MACHO_UNIBIN"',
                '"FileName":"macho-slice-1.macho"',
                '"FileType":"CL_TYPE_MACHO"',
                '"MachO":\\{',
                '"Universal":true',
                '"FileCount":1',
                '"SliceCount":1',
                '"EntryPoint":"0x200"',
            ],
        )
