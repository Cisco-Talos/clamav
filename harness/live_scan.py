#!/usr/bin/env python3
"""Check clean and EICAR verdicts using real fanotify and a dedicated clamd."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile
import time


EICAR = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def check_scan(scanner, log, path, contents, verdict):
    """Retry the write until the watch is ready and clamd records this file."""
    deadline = time.monotonic() + 15
    with log.open(errors="replace") as records:
        records.seek(0, os.SEEK_END)
        while time.monotonic() < deadline:
            if scanner.poll() is not None:
                raise RuntimeError(f"clamonacc exited with status {scanner.returncode}")
            # Root and the daemon user are excluded from scanning.
            subprocess.run(
                ["setpriv", "--reuid=1", "--regid=1", "--clear-groups", "tee", str(path)],
                input=contents.encode(), stdout=subprocess.DEVNULL, check=True,
            )
            time.sleep(0.2)
            for line in records:
                if f"{path}: " in line and line.rstrip().endswith(verdict):
                    print(f"{path.name}: {verdict}")
                    return
    raise RuntimeError(f"clamd did not log {verdict} for {path}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--config", required=True, type=Path, help="test clamd.conf")
    parser.add_argument("--log", required=True, type=Path, help="test clamd log")
    parser.add_argument("--directory", required=True, type=Path, help="parent for temporary files")
    args = parser.parse_args()
    if os.geteuid() != 0:
        parser.error("run as root with CAP_SYS_ADMIN")
    with tempfile.TemporaryDirectory(dir=args.directory.resolve()) as directory:
        root = Path(directory)
        root.chmod(0o755)
        watch = root / "watch"
        watch.mkdir()
        os.chown(watch, 1, 1)
        config = root / "clamd.conf"
        config.write_text(args.config.read_text() +
                          f"\nOnAccessIncludePath {watch}\nOnAccessExcludeRootUID yes\n")
        scanner = subprocess.Popen([str(args.binary.resolve()), "-F", "-c", str(config)])
        try:
            check_scan(scanner, args.log, watch / "clean.txt", "hello\n", "OK")
            check_scan(scanner, args.log, watch / "eicar.com", EICAR, " FOUND")
        finally:
            scanner.terminate()
            try:
                scanner.wait(timeout=10)
            except subprocess.TimeoutExpired:
                scanner.kill()
                scanner.wait()
                raise


if __name__ == "__main__":
    main()
