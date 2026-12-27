#!/bin/sh
# Exercise the C executable in isolation, using a local socket and fake fanotify.
set -eu
binary=${1:-build/clamonacc/clamonacc}
if [ ! -x "$binary" ] || [ ! -f "$binary" ]; then
    echo "Usage: $0 /path/to/C/clamonacc" >&2
    exit 2
fi
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
export TMPDIR="$scratch" CLAMONACC_TEST_TMPDIR="$scratch"
cc -shared -fPIC -O2 -o "$scratch/libfakefan.so" "$here/fake_fanotify_preload.c"
for suite in "$here"/test_clamonacc_*.py; do
    echo "Running ${suite##*/}"
    python3 -B "$suite" --binary "$binary" --preload "$scratch/libfakefan.so" -v
done
