"""Run source-derived action registration cases through the shipped entrypoint."""
import json
from pathlib import Path
import subprocess
import sys

binary, preload, case, *mode = sys.argv[1:]
app = Path(__file__).resolve().parents[2]
options = {
    "copy-file": ["--copy={conf}"],
    "move-file": ["--move={conf}"],
    "copy-missing": ["--copy={missing}"],
    "move-missing": ["--move={missing}"],
    "move-precedence": ["--move={conf}", "--copy={tmp}", "--remove"],
    "copy-precedence": ["--copy={conf}", "--remove"],
    "valid-move": ["--move={tmp}", "--copy={conf}", "--remove"],
    "missing-move": ["--move={missing}", "--copy={conf}", "--remove"],
    "ping": ["--copy={conf}", "--ping=1:0"],
}[case]
# {conf} stays the clamd.conf file the action cases use as a non-directory
# target; the scanner is configured through clamonacc.conf, which names it.
scenario = dict(argv=["-c", "{onacc}", "-F"] + options,
                conf="LocalSocket {sock}\n",
                onacc="ClamdConfig {conf}\nOnAccessMaxThreads 1\nOnAccessExcludeUID 4294967294\n",
                clamd="pong", timeout=1)
run = subprocess.run([sys.executable, "harness/run_scenario.py", "--preload", preload, binary],
                     cwd=app, input=json.dumps(scenario), text=True,
                     capture_output=True, timeout=15)
assert run.returncode == 0, (run.stdout, run.stderr)
report = json.loads(run.stdout)
rejected = case in ("copy-file", "move-file", "move-precedence", "copy-precedence")
if rejected:
    expected = dict(exit=2, stdout="",
                    stderr="ERROR: '{conf}' doesn't exist or is not a directory\nERROR: Clamonacc: can't setup client\n",
                    clamd_received=["zPING"])
elif case == "ping":
    expected = dict(exit=0, stdout="PONG\n", stderr="", clamd_received=["zPING"] * 2)
else:
    expected = dict(exit=None,
                    stdout="" if case == "valid-move" else "action_setup: Failed to get realpath of {missing}\n",
                    stderr="ERROR: ClamInotif: Please specify at least one path with OnAccessIncludePath\n",
                    clamd_received=["zPING"] * 3)
assert report == expected, (case, report, expected, run.stderr)
