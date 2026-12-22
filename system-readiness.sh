#!/bin/sh
# Opens System Readiness. It carries its own Python in runtime/: nothing to install, no root needed.
# With a screen it opens the window. On a server without one it walks you through in the terminal.
# --cli is for scripts, --help lists everything.
here=$(cd "$(dirname "$0")" && pwd)
python="$here/runtime/bin/python3"
# a share can be mounted so that nothing on it may be started, then the system's own Python does it
"$python" -c "" 2>/dev/null || python=python3
if [ $# -eq 0 ] && [ -z "${DISPLAY:-}${WAYLAND_DISPLAY:-}" ]; then
	set -- --guide
fi
if [ $# -eq 0 ] && python3 -c 'import sys, tkinter; sys.exit(sys.version_info < (3, 10))' >/dev/null 2>&1; then
	# the system's own Python draws smoother text in windows, so it's used when it's there
	python=python3
fi
exec "$python" -E -s -B "$here/tools/readiness.py" "$@"
