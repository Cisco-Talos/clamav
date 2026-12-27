#!/usr/bin/env python3
"""Characterize the C scanner's CLI, clamd requests, and signal lifecycle.

Run with --binary PATH [--preload PATH]. The same tests can drive a rewrite
binary; no C functions are mocked. Only fanotify is replaced, using the
existing rootless syscall shim. A real Unix socket records raw clamd commands.
All scanners run in the foreground and every process/thread is reaped, even
when an assertion fails. CLAMONACC_TEST_TMPDIR chooses the artifact parent.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest

def normalise(text: str, subs: dict[str, str]) -> str:
    for token, value in sorted(subs.items(), key=lambda kv: -len(kv[1])):
        text = text.replace(value, "{" + token + "}")
    # The two binaries report OS errors identically but may differ in
    # incidental timing text; strip durations and PIDs.
    text = re.sub(r"\b\d+(\.\d+)?\s*(ms|s|seconds)\b", "<t>", text)
    text = re.sub(r"\bpid \d+\b", "pid <n>", text)
    # Each build's compiled-in default config path.
    text = text.replace("/usr/local/etc/clamd.conf", "{default_conf}").replace("/etc/clamav/clamd.conf", "{default_conf}")
    return text

def wait_signal_ready(process, fan_log, timeout):
    """Observe mark admission and installed stop handlers, for either scanner.

    No fixed startup delay or synthetic scanner output. The blocked SIGSEGV
    bit belongs to Rust's synchronous signal descriptor; C catches it instead.
    """
    deadline = time.monotonic() + timeout
    handled = sum(1 << (int(sig) - 1) for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGUSR2))
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        try:
            status = dict(line.split(':', 1) for line in Path(f'/proc/{process.pid}/status').read_text().splitlines() if ':' in line)
            caught = int(status['SigCgt'].strip(), 16)
            marks = fan_log.read_text() if fan_log.exists() else ''
            if caught & handled == handled and any(line.startswith('mark ') for line in marks.splitlines()):
                return True
        except FileNotFoundError:
            return False
        time.sleep(0.005)
    return False


HERE = Path(__file__).resolve().parent
DEFAULT_BINARY = HERE.parent / "build/clamonacc/clamonacc"
BASE_CONF = "LocalSocket {sock}\nOnAccessMaxThreads 1\n"
EXCLUDED = BASE_CONF + "OnAccessExcludeRootUID yes\n"
WATCHED = EXCLUDED + "OnAccessDisableDDD yes\nOnAccessIncludePath {tmp}\n"
EXCLUSION_ERROR = (
    "ERROR: Clamonacc: at least one of OnAccessExcludeUID, OnAccessExcludeUname, "
    "or OnAccessExcludeRootUID must be specified ... it is recommended you exclude "
    "the clamd instance UID or uname to prevent infinite event scanning loops\n"
)


@contextmanager
def socket_directory(directory):
    # sockaddr_un is only 108 bytes. /proc/self/fd keeps the socket name
    # short even when the caller stores fixtures deep inside a workspace.
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


class Clamd:
    """Small bounded server; reply=None means read the command and close."""

    def __init__(self, path: str, reply: bytes | None):
        self.reply = reply
        self.commands: list[bytes] = []
        self.errors: list[Exception] = []
        self.stop = threading.Event()
        self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.listener.bind(path)
        except Exception:
            self.listener.close()
            raise
        self.listener.listen(16)
        self.listener.settimeout(0.05)
        self.thread = threading.Thread(target=self.serve)
        self.thread.start()

    def serve(self):
        try:
            while True:
                try:
                    conn, _ = self.listener.accept()
                except socket.timeout:
                    if self.stop.is_set():
                        return
                    continue
                with conn:
                    conn.settimeout(10)
                    session = False
                    request_id = 0
                    while True:
                        data = b""
                        while not data.endswith(b"\0") and not data.endswith(b"\n"):
                            try:
                                chunk = conn.recv(1)
                            except (socket.timeout, ConnectionResetError):
                                chunk = b""
                            if not chunk:
                                break
                            data += chunk
                        if not data:
                            # A failed first send still opened a connection;
                            # retain its empty payload for fault assertions.
                            # An IDSESSION close is not an extra command.
                            if not session:
                                self.commands.append(data)
                            break
                        self.commands.append(data)
                        if data == b"zIDSESSION\0":
                            session = True
                            continue
                        if self.reply is not None:
                            request_id += 1
                            reply = (f"{request_id}: ".encode() if session else b"") + self.reply
                            try:
                                conn.sendall(reply)
                            except (BrokenPipeError, ConnectionResetError):
                                pass
                        if not session:
                            break
        except Exception as exc:
            self.errors.append(exc)

    def close(self):
        self.stop.set()
        self.thread.join(10)
        self.listener.close()
        if self.thread.is_alive():
            raise AssertionError("fake clamd thread did not stop")
        if self.errors:
            raise AssertionError(self.errors)


class StartupContract(unittest.TestCase):
    binary = DEFAULT_BINARY
    preload = HERE / "libfakefan.so"

    def run_cli(self, *argv, conf=BASE_CONF, server=False, reply=b"PONG\0",
                mode=None, stop_signal=None, env_overrides=None):
        with tempfile.TemporaryDirectory(
            prefix="clamonacc-startup-", dir=os.environ.get("CLAMONACC_TEST_TMPDIR")
        ) as directory, socket_directory(directory) as descriptor:
            tmp = Path(directory)
            subs = {"tmp": directory, "sock": f"/proc/self/fd/{descriptor}/clamd.sock",
                    "conf": str(tmp / "clamd.conf"), "missing": str(tmp / "missing")}

            def sub(text):
                for key, value in subs.items():
                    text = text.replace("{" + key + "}", value)
                return text

            if conf is not None:
                Path(subs["conf"]).write_text(sub(conf))
            env = {"PATH": os.environ.get("PATH", ""), "HOME": directory,
                   "LANG": "C", "LC_ALL": "C", "LD_PRELOAD": str(self.preload),
                   "FAKE_FANOTIFY_LOG": str(tmp / "fanotify.log")}
            if mode is not None:
                env["FAKE_FANOTIFY"] = mode
            if env_overrides:
                env.update({key: sub(value) for key, value in env_overrides.items()})
            daemon = Clamd(subs["sock"], reply) if server else None
            process = None
            try:
                process = subprocess.Popen(
                    [str(self.binary), *[sub(arg) for arg in argv]], cwd=tmp,
                    env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    start_new_session=True, pass_fds=(descriptor,),
                )
                if stop_signal is not None:
                    if not wait_signal_ready(process, tmp / "fanotify.log", 30):
                        raise AssertionError("scanner did not become ready: " + repr(process.poll()))
                    # C installs its main handlers before the consumer finishes
                    # thpool_init and installs its pthread cleanup handler.
                    # Cancelling that initialization can strand pool threads.
                    # The two-group Rust scanner has no C consumer thread.
                    if sum(line.startswith("init ") for line in
                           (tmp / "fanotify.log").read_text().splitlines()) == 1:
                        deadline = time.monotonic() + 30
                        while True:
                            log = tmp / "scanner.log"
                            if log.exists() and "ClamScanQueue: waiting to consume events ...\n" in log.read_text():
                                break
                            if process.poll() is not None or time.monotonic() >= deadline:
                                raise AssertionError("C scan queue did not become ready")
                            time.sleep(0.005)
                    process.send_signal(stop_signal)
                out, err = process.communicate(timeout=30)
            finally:
                try:
                    if process is not None:
                        if process.poll() is None:
                            try:
                                os.killpg(process.pid, signal.SIGKILL)
                            except ProcessLookupError:
                                pass
                        process.communicate(timeout=10)
                finally:
                    if daemon is not None:
                        daemon.close()
            result = {
                "exit": process.returncode,
                "stdout": normalise(out.decode(), subs),
                "stderr": normalise(err.decode(), subs),
                "commands": daemon.commands if daemon else [],
                "fanotify": (tmp / "fanotify.log").read_text().splitlines()
                if (tmp / "fanotify.log").exists() else [],
                "log": normalise((tmp / "scanner.log").read_text(), subs)
                if (tmp / "scanner.log").exists() else "",
                "faults": (tmp / "faults.log").read_text().splitlines()
                if (tmp / "faults.log").exists() else [],
            }
            return result

    def assert_result(self, result, code, stdout="", stderr="", commands=()):
        self.assertEqual(result["exit"], code, result)
        self.assertEqual(result["stdout"], stdout)
        self.assertEqual(result["stderr"], stderr)
        self.assertEqual(result["commands"], list(commands))

    def test_help_needs_readable_config(self):
        result = self.run_cli("--help", "-c", "{missing}", conf=None)
        self.assert_result(result, 2, stderr=(
            "ERROR: Clamonacc: can't parse clamd configuration file {missing}\n"))
        self.assertEqual(result["fanotify"], [])

    def test_help_with_valid_config_succeeds_without_fanotify(self):
        result = self.run_cli("--help", "-c", "{conf}", mode="eperm")
        self.assertEqual(result["exit"], 0)
        self.assertEqual(result["stderr"], "")
        self.assertIn("clamonacc [options] [file/directory/-]\n", result["stdout"])
        for option in ("--watch-list=FILE", "--exclude-list=FILE", "--ping",
                       "--wait", "--fdpass", "--stream", "--allmatch"):
            self.assertIn(option, result["stdout"])
        self.assertEqual(result["fanotify"], [])
        self.assertEqual(result["commands"], [])

    def test_help_wins_over_version_and_ping(self):
        result = self.run_cli("-h", "-V", "--ping=1:0", "-c", "{conf}", server=True)
        self.assertEqual(result["exit"], 0)
        self.assertIn("Show this help", result["stdout"])
        self.assertEqual(result["stderr"], "")
        self.assertEqual(result["commands"], [])
        self.assertEqual(result["fanotify"], [])

    def test_unknown_cli_option(self):
        result = self.run_cli("--not-a-clamonacc-option")
        self.assertEqual(result["exit"], 2)
        self.assertIn("can't parse command line options\n", result["stderr"])
        self.assertEqual(result["stdout"], "")
        self.assertEqual(result["fanotify"], [])

    def test_invalid_config_precedes_help(self):
        result = self.run_cli("-c", "{conf}", "--help", conf="Unrecognized yes\n")
        self.assertEqual(result["exit"], 2)
        self.assertIn("Unknown option Unrecognized", result["stderr"])
        self.assertIn("can't parse clamd configuration file {conf}", result["stderr"])
        self.assertEqual(result["stdout"], "")
        self.assertEqual(result["fanotify"], [])

    def test_logger_failure_precedes_help_and_config(self):
        result = self.run_cli("--log={missing}/out.log", "--help", "-c", "{conf}")
        self.assertEqual(result["exit"], 3)
        self.assertIn("ClamClient: problem with internal logger", result["stderr"])
        self.assertEqual(result["fanotify"], [])

    def test_version_requires_fanotify_permission(self):
        result = self.run_cli("-V", "-c", "{conf}", mode="eperm", server=True)
        self.assert_result(result, 2, stderr=(
            "ERROR: Clamonacc: fanotify_init failed: Operation not permitted\n"
            "ERROR: Clamonacc: clamonacc must have elevated permissions ... exiting ...\n"))
        self.assertEqual(len(result["fanotify"]), 1)

    def test_fanotify_invalid_flags_has_no_permission_hint(self):
        result = self.run_cli("--ping=1:0", "-c", "{conf}", mode="einval")
        self.assert_result(result, 2, stderr=(
            "ERROR: Clamonacc: fanotify_init failed: Invalid argument\n"))

    def test_version_prints_server_reply_but_exits_two(self):
        result = self.run_cli("--version", "-c", "{conf}", server=True,
                              reply=b"ClamAV fixture/27000/date\0")
        self.assert_result(result, 2, "ClamAV fixture/27000/date\n",
                           commands=(b"zPING\0", b"zVERSION\0"))

    def test_version_prints_unvalidated_server_reply(self):
        result = self.run_cli("-V", "-c", "{conf}", server=True,
                              reply=b"UNKNOWN COMMAND\0")
        self.assert_result(result, 2, "UNKNOWN COMMAND\n",
                           commands=(b"zPING\0", b"zVERSION\0"))

    def test_version_empty_reply_has_no_fallback(self):
        result = self.run_cli("-V", "-c", "{conf}", server=True, reply=None)
        self.assert_result(result, 2, commands=(b"zPING\0", b"zVERSION\0"))

    def test_version_connection_failure_uses_local_fallback(self):
        result = self.run_cli("-V", "-c", "{conf}")
        self.assertEqual(result["exit"], 2)
        self.assertRegex(result["stdout"], r"^ClamAV [^\n]+\n$")
        self.assertIn("Could not connect to clamd", result["stderr"])
        self.assertIn("could not check to see if daemon was remote", result["stderr"])
        self.assertEqual(result["commands"], [])

    def test_version_wins_over_ping(self):
        result = self.run_cli("-V", "--ping=1:0", "-c", "{conf}", server=True)
        self.assert_result(result, 2, "PONG\n", commands=(b"zPING\0", b"zVERSION\0"))

    def test_ping_success_skips_exclusion_check(self):
        result = self.run_cli("--ping=1:0", "-c", "{conf}", server=True)
        self.assert_result(result, 0, "PONG\n", commands=(b"zPING\0", b"zPING\0"))

    def test_ping_does_not_read_or_validate_response(self):
        result = self.run_cli("--ping=1:0", "-c", "{conf}", server=True,
                              reply=b"not a pong\0")
        self.assert_result(result, 0, "PONG\n", commands=(b"zPING\0", b"zPING\0"))

    def test_ping_success_when_server_closes_without_reply(self):
        result = self.run_cli("--ping=1:0", "-c", "{conf}", server=True, reply=None)
        self.assert_result(result, 0, "PONG\n", commands=(b"zPING\0", b"zPING\0"))

    def test_ping_timeout_is_twenty_one(self):
        result = self.run_cli("--ping=1:0", "-c", "{conf}")
        self.assert_result(result, 21, (
            "ClamClient: Initial connection failed, Couldn't connect to server. Will try again...\n"
            "PING timeout exceeded; No response from clamd\n"))

    def test_ping_invalid_attempt_is_usage_exit(self):
        result = self.run_cli("--ping=bad:0", "-c", "{conf}", server=True)
        self.assert_result(result, 2, stderr=(
            "WARNING: attempt_str would go past end of buffer\n"), commands=(b"zPING\0",))

    def test_wait_timeout_is_twenty_one(self):
        result = self.run_cli("--wait", "--ping=1:0", "-c", "{conf}")
        self.assert_result(result, 21, (
            "ClamClient: Initial connection failed, Couldn't connect to server. Will try again...\n"
            "Wait timeout exceeded; Could not connect to clamd\n"))

    def test_wait_invalid_ping_interval_is_usage_exit(self):
        result = self.run_cli("--wait", "--ping=1:bad", "-c", "{conf}", server=True)
        self.assert_result(result, 2, stderr=(
            "WARNING: interval_str would go past end of buffer\n"), commands=(b"zPING\0",))

    def test_wait_success_continues_into_exclusion_check(self):
        result = self.run_cli("--wait", "--ping=1:0", "-F", "-c", "{conf}", server=True)
        self.assert_result(result, 2, stderr=EXCLUSION_ERROR,
                           commands=(b"zPING\0",) * 3)

    def test_no_exclusion_is_rejected(self):
        result = self.run_cli("-F", "-c", "{conf}", server=True)
        self.assert_result(result, 2, stderr=EXCLUSION_ERROR, commands=(b"zPING\0",))

    def test_uid_zero_does_not_enable_exclusion(self):
        result = self.run_cli("-F", "-c", "{conf}", server=True,
                              conf=BASE_CONF + "OnAccessExcludeUID 0\n")
        self.assert_result(result, 2, stderr=EXCLUSION_ERROR, commands=(b"zPING\0",))

    def test_local_connection_failure_precedes_exclusion(self):
        result = self.run_cli("-F", "-c", "{conf}")
        self.assert_result(result, 2, stderr=(
            "ERROR: ClamClient: Could not connect to clamd, Couldn't connect to server\n"
            "ERROR: Clamonacc: daemon is local, but a connection could not be established\n"))

    def test_nonzero_uid_reaches_fanotify_setup(self):
        result = self.run_cli("-F", "-c", "{conf}", server=True,
                              conf=BASE_CONF + "OnAccessExcludeUID 12345\nOnAccessDisableDDD yes\n")
        self.assert_result(result, 2, stderr=(
            "ERROR: ClamFanotif: please specify at least one path with OnAccessIncludePath\n"
            "ERROR: Clamonacc: can't setup fanotify\n"), commands=(b"zPING\0",) * 3)

    def test_unknown_uname_satisfies_startup_exclusion(self):
        result = self.run_cli("-F", "-c", "{conf}", server=True,
                              conf=BASE_CONF + "OnAccessExcludeUname nonexistent-clamonacc-user\nOnAccessDisableDDD yes\n")
        self.assert_result(result, 2, stderr=(
            "ERROR: ClamFanotif: please specify at least one path with OnAccessIncludePath\n"
            "ERROR: Clamonacc: can't setup fanotify\n"), commands=(b"zPING\0",) * 3)

    def test_action_target_regular_file_stops_client_setup(self):
        result = self.run_cli("-F", "--move={conf}", "-c", "{conf}",
                              conf=EXCLUDED, server=True)
        self.assert_result(result, 2, stderr=(
            "ERROR: '{conf}' doesn't exist or is not a directory\n"
            "ERROR: Clamonacc: can't setup client\n"), commands=(b"zPING\0",))

    def stop_scanner(self, *options, conf=WATCHED, sig=signal.SIGTERM):
        return self.run_cli("-F", "-v", "--log={tmp}/scanner.log", "-c", "{conf}",
                            *options, conf=conf, server=True, stop_signal=sig)

    def assert_stopped(self, result):
        self.assertEqual(result["exit"], 0, result)
        # The Rust client changes only the precise startup command sequence. A two-group
        # receipt is mandatory for the session alternative; all signal, exit,
        # diagnostics and stop assertions below are shared with C.
        if result["commands"] == [b"zPING\0", b"zIDSESSION\0", b"zPING\0"]:
            self.assertEqual(sum(line.startswith("init ") for line in result["fanotify"]), 2)
        else:
            self.assertEqual(result["commands"], [b"zPING\0"] * 3)
        self.assertIn("Clamonacc: stopped\n", result["stdout"])
        self.assertIn("ClamScanQueue: stopped\n", result["stdout"])
        self.assertIn("Clamonacc: daemon is local\n", result["log"])
        self.assertIn("Clamonacc: beginning event loops\n", result["log"])

    def test_sigterm_stops_foreground_scanner(self):
        result = self.stop_scanner()
        self.assert_stopped(result)
        self.assertEqual(result["stderr"], "")

    def test_sigint_stops_foreground_scanner(self):
        result = self.stop_scanner(sig=signal.SIGINT)
        self.assert_stopped(result)
        self.assertEqual(result["stderr"], "")

    def test_sigusr2_stops_foreground_scanner(self):
        result = self.stop_scanner(sig=signal.SIGUSR2)
        self.assert_stopped(result)
        self.assertEqual(result["stderr"], "")

    def test_sigsegv_handler_reports_fatal_error_but_exits_zero(self):
        result = self.stop_scanner(sig=signal.SIGSEGV)
        self.assert_stopped(result)
        self.assertIn("clamonacc has experienced a fatal error", result["stderr"])

    def test_stream_client_selection(self):
        result = self.stop_scanner("--stream")
        self.assert_stopped(result)
        self.assertIn("client setup to scan via streaming\n", result["log"])

    def test_fdpass_client_selection(self):
        result = self.stop_scanner("--fdpass")
        self.assert_stopped(result)
        self.assertIn("client setup to scan via fd passing\n", result["log"])

    def test_allmatch_client_selection(self):
        result = self.stop_scanner("--allmatch")
        self.assert_stopped(result)
        self.assertIn("client setup to scan in all-match mode\n", result["log"])

    def test_wait_success_enters_event_loop(self):
        result = self.stop_scanner("--wait", "--ping=1:0")
        self.assertEqual(result["exit"], 0, result)
        self.assertEqual(result["commands"], [b"zPING\0"] * 5)
        self.assertNotIn("PONG\n", result["stdout"])
        self.assertIn("Clamonacc: stopped\n", result["stdout"])

    def test_ddd_thread_is_stopped_with_scanner(self):
        result = self.stop_scanner(conf=EXCLUDED + "OnAccessIncludePath {tmp}\n")
        self.assert_stopped(result)
        self.assertIn("ClamInotif: stopped\n", result["stdout"])

    def test_log_records_ping_and_initial_separator(self):
        result = self.run_cli("--log={tmp}/scanner.log", "--ping=1:0", "-c", "{conf}", server=True)
        self.assert_result(result, 0, "--------------------------------------\nPONG\n",
                           commands=(b"zPING\0",) * 2)
        self.assertEqual(result["log"], "--------------------------------------\nPONG\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=DEFAULT_BINARY)
    parser.add_argument("--preload", type=Path, default=HERE / "libfakefan.so")
    args, remaining = parser.parse_known_args()
    StartupContract.binary = args.binary.resolve()
    StartupContract.preload = args.preload.resolve()
    unittest.main(argv=[__file__, *remaining])
