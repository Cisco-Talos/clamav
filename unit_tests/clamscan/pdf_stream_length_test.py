# Copyright (C) 2020-2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

"""
Run clamscan tests for the length of extracted PDF streams.
"""

import hashlib
import sys

sys.path.append('../unit_tests')
import testcase


PAYLOAD = b'ClamAV-Test-File-PDF-Stream-Length-Payload'


def make_pdf(stream_obj, extra_objs=()):
    '''
    Build a PDF with an uncompressed embedded file stream in object 5.
    '''
    objs = [
        b'<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles << /Names [(payload.bin) 4 0 R] >> >> >>',
        b'<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
        b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>',
        b'<< /Type /Filespec /F (payload.bin) /EF << /F 5 0 R >> >>',
        stream_obj,
    ] + list(extra_objs)

    out = b'%PDF-1.7\n'
    offsets = []
    for i, obj in enumerate(objs, 1):
        offsets.append(len(out))
        out += b'%d 0 obj\n' % i + obj + b'\nendobj\n'

    xref = len(out)
    out += b'xref\n0 %d\n0000000000 65535 f \n' % (len(objs) + 1)
    out += b''.join(b'%010d 00000 n \n' % offset for offset in offsets)
    out += b'trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n' % (len(objs) + 1, xref)
    return out


class TC(testcase.TestCase):
    @classmethod
    def setUpClass(cls):
        super(TC, cls).setUpClass()

        # Hash signature for the exact embedded file content.
        # If the stream is extracted with the EOL before "endstream", it won't match.
        (TC.path_tmp / 'pdf-payload.hdb').write_text(
            '{}:{}:PDF.Stream.Length.Payload\n'.format(hashlib.md5(PAYLOAD).hexdigest(), len(PAYLOAD))
        )

        n = len(PAYLOAD)
        TC.testfiles = {
            # Direct /Length followed by another key.
            'length-then-key.pdf': make_pdf(
                b'<< /Length %d /Type /EmbeddedFile >>\nstream\n' % n + PAYLOAD + b'\nendstream'),
            # Direct /Length followed by a space and the end of the dictionary.
            'length-then-end.pdf': make_pdf(
                b'<< /Type /EmbeddedFile /Length %d >>\nstream\n' % n + PAYLOAD + b'\r\nendstream'),
            # Direct /Length as the last key.
            'length-last.pdf': make_pdf(
                b'<< /Type /EmbeddedFile /Length %d>>\nstream\n' % n + PAYLOAD + b'\nendstream'),
            # Indirect /Length followed by another key.
            'length-indirect.pdf': make_pdf(
                b'<< /Length 6 0 R /Type /EmbeddedFile >>\nstream\n' + PAYLOAD + b'\nendstream',
                extra_objs=[b'%d' % n]),
            # Indirect /Length with a comment and line breaks between its parts.
            'length-indirect-comment.pdf': make_pdf(
                b'<< /Length 6 % length object\n0\nR /Type /EmbeddedFile >>\nstream\n' + PAYLOAD + b'\nendstream',
                extra_objs=[b'%d' % n]),
            # No /Length, so the length is calculated from the stream size with the EOL trimmed.
            'no-length.pdf': make_pdf(
                b'<< /Type /EmbeddedFile >>\nstream\n' + PAYLOAD + b'\r\nendstream'),
        }
        for name, data in TC.testfiles.items():
            (TC.path_tmp / name).write_bytes(data)

    @classmethod
    def tearDownClass(cls):
        super(TC, cls).tearDownClass()

    def setUp(self):
        super(TC, self).setUp()

    def tearDown(self):
        super(TC, self).tearDown()
        self.verify_valgrind_log()

    def test_pdf_stream_length(self):
        self.step_name('Test that uncompressed PDF streams are extracted with the correct length')

        for name in TC.testfiles:
            command = '{valgrind} {valgrind_args} {clamscan} -d {path_db} {testfile}'.format(
                valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, clamscan=TC.clamscan,
                path_db=TC.path_tmp / 'pdf-payload.hdb',
                testfile=TC.path_tmp / name,
            )
            output = self.execute_command(command)

            assert output.ec == 1  # virus found

            expected_stdout = [
                '{}: PDF.Stream.Length.Payload.UNOFFICIAL FOUND'.format(name),
            ]
            self.verify_output(output.out, expected=expected_stdout)
