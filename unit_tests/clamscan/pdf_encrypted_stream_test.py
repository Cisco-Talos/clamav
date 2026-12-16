# Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.

"""
Scan streams inside encrypted PDFs.

A PDF encrypted with an owner password only (empty user password) is
decrypted by ClamAV. A stream object without a /Filter entry must then be
scanned as its decrypted content, not as ciphertext.
"""

import sys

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
        self.verify_valgrind_log()

    def _scan(self, filename):
        testfile = TC.path_source / 'unit_tests' / 'input' / 'pdf_scanfiles' / filename
        command = '{valgrind} {valgrind_args} {clamscan} -d {path_db} {testfile}'.format(
            valgrind=TC.valgrind, valgrind_args=TC.valgrind_args, clamscan=TC.clamscan,
            path_db=TC.path_source / 'unit_tests' / 'input' / 'other_sigs' / 'Clamav-Unit-Test-Signature.ndb',
            testfile=testfile,
        )
        output = self.execute_command(command)
        self.verify_output(output.out, expected=['NDB.Clamav-Unit-Test-Signature.UNOFFICIAL FOUND'])
        assert output.ec == 1  # virus

    def test_unfiltered_stream_plain(self):
        self.step_name('Unfiltered stream in an unencrypted PDF is scanned')
        self._scan('pdf_unfiltered_stream.pdf')

    def test_unfiltered_stream_encrypted(self):
        self.step_name('Unfiltered stream in an owner-password-only encrypted PDF is scanned')
        self._scan('pdf_unfiltered_stream_encrypted.pdf')

    def test_flate_stream_encrypted(self):
        self.step_name('FlateDecode stream in an owner-password-only encrypted PDF is scanned')
        self._scan('pdf_flate_stream_encrypted.pdf')
