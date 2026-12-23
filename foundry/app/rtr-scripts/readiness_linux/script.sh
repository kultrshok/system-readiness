#!/bin/sh
# readiness_linux: starts the System Readiness checks on this system, or hands its last result to a Fusion SOAR workflow.
# Input, one JSON text as the last argument: {"action": "start" or "read", "tool_path": "folder of the tool"}. Output: one JSON line.
folder=${READINESS_FOLDER:-/var/lib/system-readiness}
for input in "$@"; do :; done

field() {
	printf '%s' "$input" | tr -d '\n' | sed -n 's/.*"'"$1"'"[[:space:]]*:[[:space:]]*"\([^"\\]*\)".*/\1/p'
}

answer() {
	printf '{"status":"%s","passed":false,"system":"%s","os":"","checked_at":"","age_hours":-1,"blocked_count":0,"warning_count":0,"blocked":"","warnings":"","fix":"%s","report":""}\n' "$1" "$(uname -n | tr -cd 'A-Za-z0-9._-')" "$2"
	exit 0
}

case "$(field action)" in
start)
	tool=$(field tool_path)
	case "$tool" in
	/*) ;;
	*) answer error "tool_path has to be a full path, such as /opt/system-readiness." ;;
	esac
	[ -f "$tool/system-readiness.sh" ] || answer error "There is no System Readiness in the folder given as tool_path."
	# the checks take minutes and a workflow step does not wait that long, so they run on their own and a later step reads the result
	setsid sh "$tool/system-readiness.sh" --scheduled --now </dev/null >/dev/null 2>&1 &
	answer started ""
	;;
read)
	file=$folder/last.json
	[ -f "$file" ] || answer missing "System Readiness has not finished a run on this system yet."
	[ "$(stat -c %u "$file")" = "${READINESS_OWNER:-0}" ] || answer untrusted "The result on this system was not written by root. Look into it, then run the checks again."
	age=$((($(date +%s) - $(stat -c %Y "$file")) / 3600))
	sed "1s/^{/{\"age_hours\":$age,/" "$file"
	;;
*)
	answer error "action has to be start or read."
	;;
esac
