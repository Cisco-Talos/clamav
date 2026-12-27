#!/usr/bin/env python3
"""Pin protocol failures at the C CLI, raw clamd wire and permission boundary.

The preload substitutes only libc/libcurl calls and requires an injection
receipt. Fault ordinals are C implementation findings; observed wire, logs and
ALLOW/DENY results are the contracts to carry to the rewrite. A deliberately
lenient daemon records incomplete requests and can answer them to expose whether
the scanner still parses replies. It never substitutes a scanner function.
"""
from __future__ import annotations

import argparse
import array
from dataclasses import dataclass
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time
import unittest

import test_clamonacc_client as client
import test_clamonacc_communication as communication
import test_clamonacc_startup as startup


@dataclass(frozen=True)
class WirePlan:
    reply_after: int | None = None
    reply: bytes = b"stream: Fixture FOUND\0"


class IncompleteClamd(communication.FramedClamd):
    """Record all bytes, including malformed frames; bound and join every worker."""

    def __init__(self, address, replies):
        self.records = []
        super().__init__(address, replies)

    def handle(self, conn):
        record = bytearray()
        self.records.append(record)
        replied = False
        try:
            with conn:
                conn.settimeout(10)
                while True:
                    data, ancillary, flags, _ = conn.recvmsg(65536, socket.CMSG_SPACE(4))
                    # No test using this server expects a successful FD transfer.
                    # Close accidental descriptors before reporting the failure.
                    descriptors = array.array("i")
                    for level, kind, value in ancillary:
                        if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                            descriptors.frombytes(value)
                    for fd in descriptors:
                        os.close(fd)
                    if descriptors or flags:
                        raise AssertionError((list(descriptors), flags))
                    if not data:
                        return
                    record.extend(data)
                    if record == b"zPING\0":
                        continue  # the scanner never reads PING replies
                    plan = self.replies
                    if (not replied and plan.reply_after is not None and
                            len(record) >= plan.reply_after):
                        conn.sendall(plan.reply)
                        # Finish the reply while continuing to drain request
                        # bytes. A held-open reply would time out after FOUND
                        # and overwrite the infection result in production C.
                        conn.shutdown(socket.SHUT_WR)
                        replied = True
        except Exception as exc:
            self.errors.append(exc)


class ProtocolFaultContract(unittest.TestCase):
    binary = startup.DEFAULT_BINARY
    preload = startup.HERE / "libfakefan.so"
    scanning = client.ClientContract.scanning
    assert_finished = client.ClientContract.assert_finished

    @classmethod
    def setUpClass(cls):
        cls.artifacts = tempfile.TemporaryDirectory(prefix="clamonacc-protocol-faults-")
        cls.addClassCleanup(cls.artifacts.cleanup)
        cls.fault_library = Path(cls.artifacts.name) / "protocol_fault.so"
        subprocess.run([
            "cc", "-shared", "-fPIC", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
            "-o", str(cls.fault_library),
            str(startup.HERE / "protocol_fault_preload.c"), "-ldl",
        ], check=True, capture_output=True, text=True)

    def fault_env(self, fault):
        return {"LD_PRELOAD": f"{self.fault_library}:{self.preload}",
                "CLAMONACC_PROTOCOL_FAULT": fault,
                "CLAMONACC_PROTOCOL_FAULT_LOG": "protocol-faults.log"}

    def assert_injected(self, scanner, fault):
        path = scanner.tmp / "protocol-faults.log"
        self.assertTrue(path.exists(), scanner.log())
        self.assertEqual(path.read_text().splitlines(), [fault])

    def exchange(self, fault, *, option="--stream", payload=b"sample", expected=b"",
                 verdict=1, reply_after=None, error=None, extra_conf="OnAccessDenyOnError yes\n"):
        with self.scanning(payloads=(payload,), options=(option,) if option else (),
                           extra_conf=extra_conf, extra_env=self.fault_env(fault),
                           reply=WirePlan(reply_after),
                           daemon_factory=IncompleteClamd) as (scanner, targets):
            self.assertEqual(scanner.event(targets[0]), verdict)
            self.assert_injected(scanner, fault)
            result = self.assert_finished(scanner, error=error)
        # The empty curl connection in FILDES mode has no command bytes.
        records = [bytes(record) for record in scanner.daemon.records if record]
        self.assertEqual(records.count(b"zPING\0"), 3, records)
        self.assertEqual([record for record in records if record != b"zPING\0"],
                         [expected] if expected else [], records)
        self.assertNotIn("Connection to clamd re-established", result["stdout"])
        return result

    def test_stream_fstat_failure_denies_when_configured(self):
        result = self.exchange(verdict=2, fault="fstat:1", error="bad file descriptor")
        self.assertIn("ERROR: onas_send_stream: Invalid args, bad file descriptor.\n", result["stderr"])
        self.assertIn("Unexpected issue; Daemon failed to scan", result["stdout"])
        self.assertNotIn("no reply from clamd", result["stdout"])

    def test_stream_command_send_failure_denies_and_stops_before_header(self):
        result = self.exchange(verdict=2, fault="curl-send:1", error="Can't send to clamd: Broken pipe")
        self.assertIn("Unexpected issue; Daemon failed to scan", result["stdout"])
        self.assertNotIn("no reply from clamd", result["stdout"])

    def test_stream_length_send_failure_denies_and_sends_only_command(self):
        result = self.exchange(verdict=2, fault="curl-send:2", expected=b"zINSTREAM\0",
                               error="Can't send to clamd: Broken pipe")
        self.assertIn("Unexpected issue; Daemon failed to scan", result["stdout"])
        self.assertNotIn("no reply from clamd", result["stdout"])






    def test_contscan_command_allocation_failure_denies_without_request(self):
        result = self.exchange(verdict=2, fault="malloc:1", option=None, error="Cannot allocate a command buffer")
        self.assertIn("Cannot allocate a command buffer: Cannot allocate memory\n", result["stderr"])
        self.assertIn("ClamMisc: Unexpected issue; Daemon failed to scan: {tmp}/sample-0\n", result["stdout"])
        self.assertNotIn("no reply from clamd", result["stdout"])

    def test_contscan_command_send_failure_denies_without_request(self):
        result = self.exchange(verdict=2, fault="curl-send:1", option=None, error="Can't send to clamd: Broken pipe")
        self.assertIn("ClamMisc: Unexpected issue; Daemon failed to scan: {tmp}/sample-0\n", result["stdout"])
        self.assertNotIn("no reply from clamd", result["stdout"])

    def test_multiscan_command_send_failure_also_denies_when_configured(self):
        result = self.exchange(verdict=2, fault="curl-send:1", option="--multiscan",
                               error="Can't send to clamd: Broken pipe")
        self.assertIn("ClamMisc: Unexpected issue; Daemon failed to scan: {tmp}/sample-0\n", result["stdout"])

    def test_allmatch_command_send_failure_also_denies_when_configured(self):
        result = self.exchange(verdict=2, fault="curl-send:1", option="--allmatch",
                               error="Can't send to clamd: Broken pipe")
        self.assertIn("ClamMisc: Unexpected issue; Daemon failed to scan: {tmp}/sample-0\n", result["stdout"])

    def test_fdpass_command_send_failure_denies_without_descriptor(self):
        result = self.exchange(verdict=2, fault="fd-send:1", option="--fdpass", error="Can't send to clamd")
        self.assertIn("ClamProto: error when fdpassing\n", result["log"])
        self.assertIn("Unexpected issue; Daemon failed to scan", result["stdout"])

    def test_fdpass_descriptor_send_failure_denies_after_command(self):
        result = self.exchange(verdict=2, fault="sendmsg:1", option="--fdpass", expected=b"zFILDES\0",
                               error="FD send failed: Input/output error")
        self.assertIn("ClamProto: error when fdpassing\n", result["log"])
        self.assertIn("Unexpected issue; Daemon failed to scan", result["stdout"])

    def inotify_open_failure(self, *, fdpass):
        with tempfile.TemporaryDirectory(prefix="clamonacc-path-fault-",
                                         dir=os.environ.get("CLAMONACC_TEST_TMPDIR")) as directory:
            tmp = Path(directory)
            watched = tmp / "watched"
            watched.mkdir()
            pending = tmp / "pending"
            pending.write_bytes(b"sample")
            target = watched / "sample"
            conf = ("LocalSocket {sock}\nOnAccessMaxThreads 1\nOnAccessExcludeUID 4294967294\n"
                    "OnAccessIncludePath {tmp}/watched\nOnAccessExtraScanning yes\n"
                    "OnAccessDenyOnError yes\nOnAccessCurlTimeout 500\n")
            with startup.socket_directory(directory) as descriptor:
                scanner = client.Scanner(self, tmp, descriptor, conf=conf,
                                         options=("--fdpass" if fdpass else "--stream",),
                                         extra_env=self.fault_env("open:1"),
                                         reply=WirePlan(), daemon_factory=IncompleteClamd)
                try:
                    scanner.ready()
                    deadline = time.monotonic() + 30
                    while "extra scanning on inotify events enabled" not in scanner.log():
                        self.assertLess(time.monotonic(), deadline, scanner.log())
                        time.sleep(.01)
                    pending.rename(target)
                    diagnostic = str(target) + ": Failed to open file. ERROR\n"
                    while diagnostic not in scanner.log():
                        self.assertLess(time.monotonic(), deadline, scanner.log())
                        time.sleep(.01)
                    self.assert_injected(scanner, "open:1")
                    result = self.assert_finished(scanner)
                finally:
                    scanner.close()
            self.assertTrue(target.exists())
            self.assertEqual(target.read_bytes(), b"sample")
            self.assertEqual([bytes(record) for record in scanner.daemon.records if record],
                             [b"zPING\0"] * 3)
            self.assertIn("{tmp}/watched/sample: Failed to open file. ERROR\n", result["log"])
            self.assertNotIn("Unexpected issue", result["stdout"])
            self.assertIn("ClamInotif: stopped\n", result["stdout"])




if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=startup.DEFAULT_BINARY)
    parser.add_argument("--preload", type=Path, default=startup.HERE / "libfakefan.so")
    args, remaining = parser.parse_known_args()
    ProtocolFaultContract.binary = args.binary.resolve()
    ProtocolFaultContract.preload = args.preload.resolve()
    unittest.main(argv=[__file__, *remaining])
