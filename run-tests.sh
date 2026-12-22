#!/bin/sh
# Runs the offline tests: made-up systems, no network.
here=$(cd "$(dirname "$0")" && pwd)
python="$here/runtime/bin/python3"
"$python" -c "" 2>/dev/null || python=python3
exec "$python" -E -s -B "$here/tests/run_tests.py"
