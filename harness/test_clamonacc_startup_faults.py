#!/usr/bin/env python3
"""CLI characterization of C startup failures at OS/library boundaries.

The fault library is compiled into a temporary directory and removed after the
suite. --binary accepts a replacement executable; the curl-specific cases are
C implementation findings, while fork/connect/thread failures describe startup
behavior at system boundaries. No clamonacc function or source is replaced.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import tempfile
import unittest

import test_clamonacc_startup as startup


class StartupFaultContract(unittest.TestCase):
    binary = startup.DEFAULT_BINARY
    preload = startup.HERE / "libfakefan.so"
    run_cli = startup.StartupContract.run_cli
    assert_result = startup.StartupContract.assert_result

    @classmethod
    def setUpClass(cls):
        cls.artifacts = tempfile.TemporaryDirectory(prefix="clamonacc-startup-faults-")
        cls.addClassCleanup(cls.artifacts.cleanup)
        cls.fault_library = Path(cls.artifacts.name) / "startup_fault.so"
        subprocess.run([
            "cc", "-shared", "-fPIC", "-Wall", "-Wextra", "-Werror", "-O2",
            "-o", str(cls.fault_library),
            str(startup.HERE / "startup_fault_preload.c"), "-ldl", "-pthread",
        ], check=True, capture_output=True, text=True)

    def fault_cli(self, fault, *args, conf=startup.WATCHED, server=True):
        return self.run_cli(
            *args, conf=conf, server=server,
            env_overrides={
                "LD_PRELOAD": f"{self.fault_library}:{self.preload}",
                "CLAMONACC_STARTUP_FAULT": fault,
                "CLAMONACC_STARTUP_FAULT_LOG": "{tmp}/faults.log",
            },
        )

    def assert_injected(self, result, fault):
        self.assertEqual(result["faults"], [fault], result)

    def test_global_init_failure_exits_two_without_diagnostic(self):
        result = self.fault_cli("curl-global:1", "-F", "-c", "{conf}")
        self.assert_injected(result, "curl-global:1")
        self.assert_result(result, 2)
        self.assertEqual(len(result["fanotify"]), 1)

    def test_global_init_failure_precedes_version_request(self):
        result = self.fault_cli("curl-global:1", "-V", "-c", "{conf}")
        self.assert_injected(result, "curl-global:1")
        self.assert_result(result, 2)

    def test_help_skips_global_init(self):
        result = self.fault_cli("curl-global:1", "-h", "-c", "{conf}")
        self.assertEqual(result["exit"], 0, result)
        self.assertIn("clamonacc [options]", result["stdout"])
        self.assertEqual(result["stderr"], "")
        self.assertEqual(result["commands"], [])
        self.assertEqual(result["fanotify"], [])
        self.assertEqual(result["faults"], [])

    def test_fork_failure_is_logged_after_stdio_redirection(self):
        result = self.fault_cli("fork:1", "--log={tmp}/scanner.log", "-c", "{conf}")
        self.assert_injected(result, "fork:1")
        self.assert_result(result, 2, "--------------------------------------\n",
                           commands=(b"zPING\0",))
        self.assertIn("ERROR: Clamonacc: could not daemonize\n", result["log"])

    def test_foreground_skips_fork(self):
        result = self.fault_cli("fork:1", "-F", "-c", "{conf}",
                                conf=startup.EXCLUDED + "OnAccessDisableDDD yes\n")
        self.assert_result(result, 2, stderr=(
            "ERROR: ClamFanotif: please specify at least one path with OnAccessIncludePath\n"
            "ERROR: Clamonacc: can't setup fanotify\n"), commands=(b"zPING\0",) * 3)
        self.assertEqual(result["faults"], [])

    def test_queue_attribute_failure_is_fatal(self):
        result = self.fault_cli("thread-attr:1", "-F", "-c", "{conf}")
        self.assert_injected(result, "thread-attr:1")
        self.assert_result(result, 2, stderr=(
            "ERROR: Clamonacc: can't setup event consumer queue\n"),
            commands=(b"zPING\0",) * 3)
        self.assertEqual(len(result["fanotify"]), 1)

    def test_queue_thread_failure_is_fatal(self):
        result = self.fault_cli("thread-create:1", "-F", "-c", "{conf}")
        self.assert_injected(result, "thread-create:1")
        self.assert_result(result, 2, stderr=(
            "ERROR: Clamonacc: can't setup event consumer queue\n"),
            commands=(b"zPING\0",) * 3)
        self.assertEqual(len(result["fanotify"]), 1)

    def test_ddd_attribute_failure_reports_fanotify_error(self):
        result = self.fault_cli("thread-attr:2", "-F", "-c", "{conf}",
                                conf=startup.EXCLUDED + "OnAccessIncludePath {tmp}\n")
        self.assert_injected(result, "thread-attr:2")
        self.assert_result(result, 2, stderr=(
            "ERROR: ClamInotif: Unable to start dynamic directory determination ... \n"
            "ERROR: Clamonacc: can't setup fanotify\n"), commands=(b"zPING\0",) * 3)

    def test_ddd_thread_failure_reports_fanotify_error(self):
        result = self.fault_cli("thread-create:2", "-F", "-c", "{conf}",
                                conf=startup.EXCLUDED + "OnAccessIncludePath {tmp}\n")
        self.assert_injected(result, "thread-create:2")
        self.assert_result(result, 2, stderr=(
            "ERROR: ClamInotif: Unable to start dynamic directory determination ... \n"
            "ERROR: Clamonacc: can't setup fanotify\n"), commands=(b"zPING\0",) * 3)

    def test_second_connection_failure_is_fatal_client_setup(self):
        result = self.fault_cli("connect:2", "-F", "-c", "{conf}")
        self.assert_injected(result, "connect:2")
        self.assert_result(result, 2, stderr=(
            "ERROR: ClamClient: Could not connect to clamd, Couldn't connect to server\n"
            "ERROR: Clamonacc: can't setup client\n"), commands=(b"zPING\0",))
        self.assertEqual(len(result["fanotify"]), 1)

    def test_third_connection_failure_exits_successfully(self):
        result = self.fault_cli("connect:3", "-F", "-c", "{conf}")
        self.assert_injected(result, "connect:3")
        self.assert_result(result, 0, stderr=(
            "ERROR: ClamClient: Could not connect to clamd, Couldn't connect to server\n"),
            commands=(b"zPING\0",) * 2)
        self.assertEqual(len(result["fanotify"]), 1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=startup.DEFAULT_BINARY)
    parser.add_argument("--preload", type=Path, default=startup.HERE / "libfakefan.so")
    args, remaining = parser.parse_known_args()
    StartupFaultContract.binary = args.binary.resolve()
    StartupFaultContract.preload = args.preload.resolve()
    unittest.main(argv=[__file__, *remaining])
