#!/bin/sh
# Opens System Readiness. It carries its own Python in runtime/: nothing to install, no root needed.
# Opens the window when a display is present, otherwise runs guided mode in the terminal.
# --cli is for scripts, --help lists everything.
here=$(cd "$(dirname "$0")" && pwd)
python="$here/runtime/bin/python3"
# shares mounted noexec cannot start the bundled Python, so fall back to the system's
"$python" -c "" 2>/dev/null || python=python3
if [ $# -eq 0 ] && [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
	set -- --guide
fi
if [ $# -eq 0 ] && python3 -c 'import sys, tkinter; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1; then
	# prefer the system Python when it has tkinter: better window text rendering
	python=python3
fi
exec "$python" -E -s -B "$here/tools/readiness.py" "$@"
