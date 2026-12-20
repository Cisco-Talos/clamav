# Copyright (C) 2020-2025 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

"""
Run clamscan tests.
"""

import sys
import os
import re
import shutil

sys.path.append('../unit_tests')
import testcase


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

        # Remove scan temps directory between tests
        if (self.path_tmp / "TD").exists():
            shutil.rmtree(self.path_tmp / "TD")

        self.verify_valgrind_log()

    def test_pdf_stats(self):
        self.step_name('Test PDF Stats')

        tempdir=self.path_tmp / "TD"
        if not os.path.isdir(tempdir):
            os.makedirs(tempdir)

        testfile = TC.path_source / 'unit_tests' / 'input' / 'other_scanfiles' / 'pdf' / 'pdf-stats-test.pdf'
        command = '{valgrind} {valgrind_args} {clamscan} -d {path_db} --gen-json --leave-temps --tempdir={tempdir} {testfile}'.format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, clamscan=TC.clamscan,
            path_db=TC.path_source / 'unit_tests' / 'input' / 'other_sigs' / 'Clamav-Unit-Test-Signature.ndb',
            tempdir=tempdir,
            testfile=testfile,
        )
        output = self.execute_command(command)

        assert output.ec == 0  # clean

        expected_strings = [
            '"JavaScriptObjectCount":1,',
            '"EmbeddedFileCount":2,',
            '"JBIG2DecodeCount":2,',
            '"OpenActionCount":2,',
            '"LaunchCount":2,',
            '"PageCount":2,',
            '"RichMediaCount":2,',
            '"AcroFormCount":2,',
            '"XFACount":2,',
            '"AutomaticActionCount":2,',
            '"StreamCount":7,',
            '"ObjectCount":16,',
            '"ObjectStreamCount":1,',
            '"TrailerCount":1,',
            '"XRefCount":1'
        ]
        self.verify_metadata_json(tempdir, expected_strings)

    def test_pdf_stream_in_font_name(self):
        self.step_name('Ignore the stream substring in a PDF font name')

        # One font dictionary and one real page content stream.
        objects = [
            b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 100 100] "
            b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /BitstreamVeraSans-Roman >>",
            b"<< /Length 4 >>\nstream\nq Q\nendstream",
        ]
        pdf = bytearray(b"%PDF-1.4\n")
        offsets = []
        for number, obj in enumerate(objects, 1):
            offsets.append(len(pdf))
            pdf.extend(b"%d 0 obj\n%s\nendobj\n" % (number, obj))
        xref = len(pdf)
        pdf.extend(b"xref\n0 6\n0000000000 65535 f \n")
        for offset in offsets:
            pdf.extend(b"%010d 00000 n \n" % offset)
        pdf.extend(b"trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % xref)
        testfile = self.path_tmp / 'font-name.pdf'
        testfile.write_bytes(pdf)

        database = TC.path_source / 'unit_tests' / 'input' / 'other_sigs' / 'Clamav-Unit-Test-Signature.ndb'
        command = f'{TC.valgrind} {TC.valgrind_args} {TC.clamscan} --debug -d "{database}" "{testfile}"'
        output = self.execute_command(command)
        self.assertEqual(output.ec, 0)
        self.verify_output(
            output.err,
            expected=['pdf_parseobj: 5 0 contains stream, size: 4'],
            unexpected=['pdf_parseobj: 4 0 contains stream', 'find_stream_bounds: Truncated stream found!'],
        )
