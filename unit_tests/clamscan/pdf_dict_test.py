# Copyright (C) 2020-2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

"""
Run clamscan tests for PDF dictionary parsing.
"""

import sys
import zlib

sys.path.append('../unit_tests')
import testcase


def make_pdf(stream_dict, stream_data):
    '''
    Build a minimal PDF with one embedded file stream using the given stream dictionary.
    '''
    objs = [
        b'<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(test.txt) 4 0 R] >> >> >>',
        b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>',
        b'<< /Type /Filespec /F (test.txt) /UF (test.txt) /EF << /F 5 0 R >> >>',
        stream_dict + b'\nstream\n' + stream_data + b'\nendstream',
    ]

    pdf = b'%PDF-1.7\n'
    offsets = []
    for i, obj in enumerate(objs, 1):
        offsets.append(len(pdf))
        pdf += b'%d 0 obj\n' % i + obj + b'\nendobj\n'

    xref = len(pdf)
    pdf += b'xref\n0 %d\n0000000000 65535 f \n' % (len(objs) + 1)
    pdf += b''.join(b'%010d 00000 n \n' % offset for offset in offsets)
    pdf += b'trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n' % (len(objs) + 1, xref)
    return pdf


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

    def test_pdf_nested_dict_with_hex_string(self):
        self.step_name('Test PDF stream dict keys after nested dicts, strings and comments')

        data = zlib.compress(b'CLAMAV-TEST-STRING-NOT-EICAR')
        tail = b' /Type /EmbeddedFile /Length %d /Filter /FlateDecode >>' % len(data)
        stream_dicts = {
            # A nested dictionary holding a hex string.
            'nested-dict-hex-string.pdf':
                b'<< /Params << /CheckSum <0123456789abcdef0123456789abcdef> /Size 28 >>' + tail,
            # Delimiters inside a literal string are not dictionary delimiters.
            'literal-string-delimiters.pdf':
                b'<< /Desc (a << b \\) c >> (d)) /Params << /Size 28 >>' + tail,
            # An unbalanced '<<' inside a literal string.
            'literal-string-open.pdf':
                b'<< /Note (<<)' + tail,
            # An unbalanced '<<' inside a comment.
            'comment-open.pdf':
                b'<< % <<\n' + tail,
            # Delimiters inside a comment are not dictionary delimiters.
            'comment-delimiters.pdf':
                b'<< /Params << /Size 28 >> % comment << >>\n' + tail,
            # A hex string directly followed by the end of a nested dictionary.
            'hex-string-then-close.pdf':
                b'<< /Params << /CheckSum <0123456789abcdef>>>' + tail,
        }

        for name, stream_dict in stream_dicts.items():
            with self.subTest(name=name):
                testfile = TC.path_tmp / name
                testfile.write_bytes(make_pdf(stream_dict, data))

                command = '{valgrind} {valgrind_args} {clamscan} -d {path_db} {testfile}'.format(
                    valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, clamscan=TC.clamscan,
                    path_db=TC.path_source / 'unit_tests' / 'input' / 'other_sigs' / 'Clamav-Unit-Test-Signature.ndb',
                    testfile=testfile,
                )
                output = self.execute_command(command)

                assert output.ec == 1  # virus
                self.verify_output(
                    output.out,
                    expected=['{}: NDB.Clamav-Unit-Test-Signature.UNOFFICIAL FOUND'.format(name)],
                )
