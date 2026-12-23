#!/usr/bin/env python3
# fleet: turns a folder full of reports into one overview, a CSV for spreadsheets and a page for a browser.
"""The newest report of each system counts. With a list of expected systems, the ones that never reported show up too."""

import html
from datetime import datetime, timedelta, timezone
from pathlib import Path

import crash_log
import gates
import history
import outputs

MAX_SYSTEMS = 100_000
ORDER = {"silent": 0, "blocked": 1, "old": 2, "passed": 3}
WORDS = {"silent": "Never reported", "blocked": "Blocked", "old": "Old report", "passed": "Passed"}


def collect(folder, expected=(), maxAge=0, now=None):
	"""(rows, count of files that could not be read). A row is a dict with system, state, result and path."""
	folder = Path(folder)
	if not folder.is_dir():
		raise gates.SettingsError("There is no folder %s." % folder)
	now = now or datetime.now(timezone.utc)
	newest, unreadable = {}, 0
	for path in folder.rglob("*.txt"):
		try:
			result = history.decode(history.read(path))[0]
		except history.RecordError as error:
			crash_log.record("A report could not be read: %s" % path.name, error)
			unreadable += 1
			continue
		key, when = short(result["system"]), datetime.fromisoformat(result["time"])
		if key not in newest or when > newest[key][0]:
			newest[key] = (when, result, path)
		if len(newest) > MAX_SYSTEMS:
			raise gates.SettingsError("There are more than %d systems in that folder." % MAX_SYSTEMS)
	rows = []
	for when, result, path in newest.values():
		old = maxAge and now - when > timedelta(days=maxAge)
		rows.append({"system": result["system"], "state": "blocked" if not result["passed"] else "old" if old else "passed", "result": result, "path": path, "days": max(0, (now - when).days), "stale": bool(old)})
	rows += [{"system": name, "state": "silent", "result": None, "path": None, "days": None, "stale": False} for name in dict.fromkeys(expected) if short(name) not in newest]
	return sorted(rows, key=lambda row: (ORDER[row["state"]], row["system"].lower())), unreadable


def short(name):
	return name.strip().split(".")[0].lower()


def expectedFrom(path):
	try:
		lines = Path(path).read_text(encoding="utf-8-sig").splitlines()
	except (OSError, UnicodeDecodeError) as error:
		raise gates.SettingsError("%s cannot be read (%s)." % (path, type(error).__name__)) from error
	return [line.split(",")[0].strip().strip('"') for line in lines if line.split(",")[0].strip().strip('"') and not line.startswith("#")]


def gateNames(rows):
	return list(dict.fromkeys(gate["name"] for row in rows if row["result"] for gate in row["result"]["gates"]))


def toCsv(rows):
	names = gateNames(rows)
	lines = []
	for row in rows:
		result = row["result"]
		if result is None:
			lines.append([outputs.safe(row["system"]), "", "", WORDS["silent"], "", "", ""] + [""] * len(names))
			continue
		whole = outputs.forPrograms(result)
		states = {gate["name"]: gate["status"] for gate in result["gates"]}
		lines.append([outputs.safe(str(v)) for v in (result["system"], result["os"], result["time"], WORDS[row["state"]], row["days"], "; ".join(whole["blocked"]), "; ".join(whole["warned"]))] + [states.get(name, "") for name in names])
	return outputs.csvText(["System", "Operating system", "Checked", "Result", "Days old", "Blocked", "Warnings"] + names, lines)


STYLE = """body{font:15px/1.5 "Segoe UI","DejaVu Sans",sans-serif;margin:0;background:#f3f4f6;color:#1f2937}
header{background:#1e3a5f;color:#fff;padding:18px 28px}h1{margin:0;font-size:24px}header p{margin:4px 0 0;color:#d6e0ec}
main{padding:20px 28px}.sum{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:18px}.sum div{background:#fff;border:1px solid #d1d5db;padding:10px 18px}.sum b{display:block;font-size:24px}
table{border-collapse:collapse;background:#fff;width:100%}th{background:#1e3a5f;color:#fff;text-align:left}th,td{padding:7px 10px;border-bottom:1px solid #d1d5db;vertical-align:top}
.chip{color:#fff;padding:2px 9px;font-size:13px;font-weight:600;white-space:nowrap}.blocked{background:#b91c1c}.old{background:#b45309}.silent{background:#6b7280}.passed{background:#15803d}
pre{white-space:pre-wrap;font:13px/1.45 inherit;font-family:inherit;margin:6px 0}summary{cursor:pointer}"""


def toPage(rows, unreadable, when):
	e = lambda value: html.escape(str(value), quote=True)
	count = {state: sum(row["state"] == state for row in rows) for state in ORDER}
	parts = ["<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>System readiness overview</title><style>%s</style></head><body>" % STYLE]
	parts.append("<header><h1>System readiness overview</h1><p>%s, %s. The newest report of each system.</p></header><main><div class=\"sum\">" % (e(gates.plural(len(rows), "system")), e(when.strftime("%Y-%m-%d %H:%M"))))
	parts += ["<div><b>%d</b>%s</div>" % (count[state], e(WORDS[state])) for state in ORDER]
	parts.append("</div>")
	if unreadable:
		parts.append("<p>%s could not be read. The names are in the error log.</p>" % e(gates.plural(unreadable, "file")))
	parts.append("<table><tr><th>Result</th><th>System</th><th>Operating system</th><th>Checked</th><th>What to do</th></tr>")
	for row in rows:
		result = row["result"]
		chip = "<span class=\"chip %s\">%s</span>" % (row["state"], e(WORDS[row["state"]]))
		if result is None:
			parts.append("<tr><td>%s</td><td>%s</td><td></td><td></td><td>No report at all. Verify that it is powered on and in scope of the policy.</td></tr>" % (chip, e(row["system"])))
			continue
		whole = outputs.forPrograms(result)
		todo = [gate for gate in result["gates"] if gate["status"] in (gates.RED, gates.WARNING)]
		title = "; ".join(part for part in ("Blocked: " + ", ".join(whole["blocked"]) if whole["blocked"] else "", "Warning: " + ", ".join(whole["warned"]) if whole["warned"] else "") if part)
		detail = "<details><summary>%s</summary>%s</details>" % (e(title), "".join("<pre>%s</pre>" % e(gates.explain(gate)) for gate in todo)) if todo else "Nothing"
		age = "" if not row["days"] else " (%s ago)" % gates.plural(row["days"], "day")
		parts.append("<tr><td>%s</td><td>%s%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (chip, e(result["system"]), " (simulation)" if result["simulated"] else "", e(result["os"]), e(result["time"][:16].replace("T", " ") + age), detail))
	parts.append("</table></main></body></html>\n")
	return "".join(parts)


def write(folder, target, expected=(), maxAge=0):
	"""overview.csv and overview.html in the target folder. Returns (rows, unreadable, paths)."""
	rows, unreadable = collect(folder, expected, maxAge)
	when = datetime.now()
	return rows, unreadable, [outputs.put(target, "overview.csv", toCsv(rows).encode("utf-8")), outputs.put(target, "overview.html", toPage(rows, unreadable, when).encode("utf-8"))]
