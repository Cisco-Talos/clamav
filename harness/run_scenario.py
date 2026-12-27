#!/usr/bin/env python3
"""Run a packaged scanner startup case from JSON on stdin."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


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


def run_case(binary, preload, scenario, tmp):
    paths = {
        "tmp": str(tmp),
        "sock": str(tmp / "clamd.sock"),
        "conf": str(tmp / "clamd.conf"),
        "onacc": str(tmp / "clamonacc.conf"),
        "missing": str(tmp / "missing" / "nothing"),
        "bin": str(binary),
    }
    for key in ("conf", "onacc"):
        Path(paths[key]).write_text(scenario[key].format_map(paths))
    argv = [str(binary)] + [arg.format_map(paths) for arg in scenario["argv"]]
    fan_log = tmp / "fanotify.log"
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp),
        "LANG": "C",
        "LC_ALL": "C",
        "LD_PRELOAD": str(preload),
        "FAKE_FANOTIFY_LOG": str(fan_log),
    }
    peer = Path(__file__).with_name("fake_clamd.py")
    daemon = subprocess.Popen([sys.executable, "-I", str(peer), paths["sock"], scenario["clamd"]])
    try:
        deadline = time.monotonic() + 5
        while not Path(paths["sock"]).is_socket():
            if daemon.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError("test clamd failed to start")
            time.sleep(0.02)
        try:
            done = subprocess.run(argv, capture_output=True, timeout=scenario["timeout"], env=env, cwd=tmp)
            code, out, err = done.returncode, done.stdout, done.stderr
        except subprocess.TimeoutExpired as timeout:
            # Successful foreground startups stay in the event loop.
            code, out, err = None, timeout.stdout or b"", timeout.stderr or b""
    finally:
        daemon.terminate()
        try:
            daemon.wait(timeout=5)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait()
            raise

    records = Path(paths["sock"] + ".log").read_text().splitlines()
    marks = fan_log.read_text().splitlines() if fan_log.exists() else []
    print("fanotify: " + json.dumps(marks), file=sys.stderr)
    return {
        "exit": code,
        "stdout": normalise(out.decode("utf-8", "replace"), paths),
        "stderr": normalise(err.decode("utf-8", "replace"), paths),
        "clamd_received": [json.loads(line)["command"] for line in records],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preload", required=True, type=Path)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="clamonacc-sc-") as directory:
        report = run_case(args.binary.resolve(), args.preload.resolve(), json.load(sys.stdin), Path(directory))
        json.dump(report, sys.stdout)
