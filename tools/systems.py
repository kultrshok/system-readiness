#!/usr/bin/env python3
# systems: remembers every system this tool has checked, and reports on all of them together.
"""One JSON file per system: its newest result, when it was first checked, when it last passed, one result a day for the charts, and its block.
Nothing is sent anywhere. Simulations are left out, so simulated systems never end up in a report.
"""

import fnmatch
import hashlib
import ipaddress
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

import crash_log
import cve_feed
import gates
import history
import outputs

FORMAT = "system-readiness-system"
FORMAT_VERSION = 1
MAX_FILE = 20_000_000
MAX_SYSTEMS = 100_000
MAX_CELL = 30_000
# one entry a day, enough for the twelve weeks that the charts show
MAX_TRAIL = 100
UNREACHED, BLOCKED, WARNINGS, PASSED = "unreached", "blocked", "warnings", "passed"
WORDS = {UNREACHED: "Couldn't be checked", BLOCKED: "Blocked", WARNINGS: "Passed with warnings", PASSED: "Passed"}
ORDER = list(WORDS)
SYSTEM_COLUMNS = ("status", "system", "address", "block", "os", "role", "checked", "days_old", "old", "blocked_count", "warning_count", "blocked", "warnings", "first_checked", "last_passed", "reached_over", "error")
FINDING_COLUMNS = ("system", "address", "severity", "gate_id", "gate", "finding", "details", "fix", "checked")
KINDS = {"workstation": "Workstations", "server": "Servers", "network": "Network devices"}
REST = "No block"


# ------------------------------------------------------------ the store
def folders(ini):
	"""Beside the tool first, then the user's own folder, the same way as the history. A folder in settings.ini is the only one."""
	return (Path(ini["systems_folder"]),) if ini["systems_folder"] else (gates.HOME / "systems", gates.userFolder() / "systems")


def moment(text):
	when = datetime.fromisoformat(text)
	if when.tzinfo is None:
		raise ValueError("time")
	return when


def isAddress(text):
	try:
		ipaddress.ip_address(text)
		return True
	except ValueError:
		return False


def short(name):
	name = name.strip().lower()
	return name if isAddress(name) else name.split(".")[0]


def addressIn(result):
	"""Where the system was reached, from "SSH to web01". Empty for a check on the spot."""
	found = re.search(r" to (\S+)", result["via"])
	return found.group(1) if found else ""


def addressOf(system, result):
	"""An appliance that was only checked from the Azure side has its resource ID as its address."""
	return system.entry["azure"] if system.network and not system.device and not system.simulated else addressIn(result)


def differ(record, address):
	"""Two systems can share a name, such as switches that are all called Switch. Different addresses mean different systems."""
	known = record["address"].lower()
	return bool(known and address and known != address.lower() and short(record["system"]) not in (short(known), short(address)))


def mark(text, length):
	return hashlib.sha256(text.lower().encode("utf-8")).hexdigest()[:length]


def stem(name):
	return "%s-%s" % (re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-.")[:80].lower() or "system", mark(name, 10))


def clean(raw):
	"""Only the known fields, with the types the rest of the tool counts on."""
	if raw["format"] != FORMAT or raw["version"] != FORMAT_VERSION:
		raise ValueError("format")
	missed = raw["unreached"]
	record = {
		"system": history.text(raw["system"]), "address": history.text(raw["address"]), "first": history.text(raw["first"]), "last_passed": history.text(raw["last_passed"]),
		"result": history.cleanResult(raw["result"]) if raw["result"] else None,
		"unreached": {"time": history.text(missed["time"]), "error": history.text(missed["error"])} if missed else None,
		"block": history.text(raw["block"], 100), "trail": [[history.text(when), state] for when, state in raw["trail"][-MAX_TRAIL:] if state in WORDS and moment(when)],
	}
	for text in (record["first"], record["last_passed"], record["unreached"]["time"] if missed else ""):
		if text:
			moment(text)
	if not record["result"] and not missed:
		raise ValueError("empty")
	return record


def read(path):
	try:
		if path.stat().st_size > MAX_FILE:
			raise ValueError("too large")
		return clean(json.loads(path.read_text(encoding="utf-8")))
	except (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError, RecursionError) as error:
		crash_log.record("A system in the list could not be read: %s" % path.name, error)
		return None


def put(path, record):
	"""Written beside it and moved over, so somebody who reads the list meanwhile never gets half a file."""
	data = json.dumps(dict({"format": FORMAT, "version": FORMAT_VERSION}, **record), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
	path.parent.mkdir(parents=True, exist_ok=True)
	fresh = path.with_name("%s.%s.tmp" % (path.stem, cve_feed.unique()))
	fresh.write_bytes(data)
	try:
		os.replace(fresh, path)
	except OSError:
		# Windows refuses to replace a file that somebody is reading
		fresh.unlink()
		path.write_bytes(data)


def everywhere(ini, change):
	"""Do change(folder) in the first folder that takes files."""
	places = folders(ini)
	for number, folder in enumerate(places, 1):
		try:
			return change(folder)
		except OSError as error:
			if number == len(places):
				raise
			crash_log.record("The list of systems beside the tool cannot be written, so the user's folder is used", error)


def find(folder, name, address):
	"""(path, record or None) for this system in this folder."""
	known = [(path, record) for path in sorted(folder.glob(stem(name) + "*.json")) for record in [read(path)] if record]
	same = [item for item in known if not differ(item[1], address)]
	same.sort(key=lambda item: item[1]["address"].lower() != address.lower())
	if same and (address or len(same) == 1 or not same[0][1]["address"]):
		return same[0]
	return folder / (stem(name) + ("-" + mark(address, 6) if address else "") + ".json"), None


def neverReached(folder, address):
	return folder / ("unreached-%s.json" % mark(address, 16))


def follow(trail, when, state):
	"""The trail with one more result. The last one of each day stays."""
	days = {}
	for entry in sorted(trail + [[when, state]], key=lambda entry: moment(entry[0])):
		days[moment(entry[0]).astimezone(timezone.utc).date()] = entry
	return list(days.values())[-MAX_TRAIL:]


def remember(ini, result, address=None):
	"""Put one result in the list. An older one than the list already has only adds to the dates."""
	if not ini["keep_systems"] or result["simulated"]:
		return None
	address = addressIn(result) if address is None else address

	def change(folder):
		path, old = find(folder, result["system"], address)
		newer = not old or not old["result"] or moment(result["time"]) >= moment(old["result"]["time"])
		shown = result if newer else old["result"]
		missed = old and old["unreached"]
		passed = [text for text in (old["last_passed"] if old else "", result["time"] if result["passed"] else "") if text]
		put(path, {
			"system": shown["system"], "address": address if newer and address else old["address"] if old else address,
			"first": min([result["time"]] + ([old["first"]] if old else []), key=moment), "last_passed": max(passed, key=moment, default=""),
			"result": shown, "unreached": missed if missed and moment(missed["time"]) > moment(shown["time"]) else None,
			"block": old["block"] if old else "", "trail": follow(old["trail"] if old else [], result["time"], verdict(result)),
		})
		if address:
			neverReached(folder, address).unlink(missing_ok=True)
		return path
	return everywhere(ini, change)


def rememberMissed(ini, missed, listed=False):
	"""Note systems that could not be checked: [(name, address, reason)]. Only names from a list of devices are added as new, a typing error is not a system."""
	if not ini["keep_systems"] or not missed:
		return
	now = datetime.now().astimezone().isoformat(timespec="seconds")

	def change(folder):
		known = [(path, record) for path in folder.glob("*.json") for record in [read(path)] if record]
		for name, address, reason in missed:
			trouble = {"time": now, "error": reason[:2000]}
			names = {name.lower(), short(name), address.lower(), short(address)} - {""}
			found = [item for item in known if address and item[1]["address"].lower() == address.lower()] or [item for item in known if {item[1]["system"].lower(), short(item[1]["system"])} & names and not differ(item[1], address)]
			for path, record in found:
				put(path, dict(record, unreached=trouble, trail=follow(record["trail"], now, UNREACHED)))
			if not found and listed:
				put(neverReached(folder, address or name), {"system": name, "address": address or name, "first": "", "last_passed": "", "result": None, "unreached": trouble, "block": "", "trail": [[now, UNREACHED]]})
	everywhere(ini, change)


def quietly(action, *args, **more):
	"""The list is secondary: when it cannot be written, the check itself still counts. Returns what went wrong, or ""."""
	try:
		action(*args, **more)
		return ""
	except OSError as error:
		crash_log.record("The list of systems could not be written", error)
		return "The list of systems could not be written (%s). The result itself is not lost." % (error.strerror or type(error).__name__)


def addReports(ini, folder):
	"""Add every saved check in a folder to the list, such as the history or the share that Group Policy runs write to. Returns (added, unreadable)."""
	folder = Path(folder)
	if not folder.is_dir():
		raise gates.SettingsError("There is no folder %s." % folder)
	if not ini["keep_systems"]:
		raise gates.SettingsError("The list of systems is turned off: keep_systems = no in settings.ini.")
	added, unreadable = 0, 0
	for path in sorted(folder.rglob("*.txt")):
		try:
			result = history.decode(history.read(path))[0]
		except history.RecordError as error:
			crash_log.record("A report could not be read: %s" % path.name, error)
			unreadable += 1
			continue
		if not result["simulated"]:
			remember(ini, result)
			added += 1
	return added, unreadable


# ------------------------------------------------------------ the list
def verdict(result):
	if not result["passed"]:
		return BLOCKED
	return WARNINGS if any(gate["status"] == gates.WARNING for gate in result["gates"]) else PASSED


def stateOf(record):
	return UNREACHED if record["unreached"] else verdict(record["result"])


def fits(record, patterns):
	"""A pattern is a name with * for any text, or a network such as 10.1.0.0/16."""
	names = {record["system"].lower(), record["address"].lower()} - {""}
	for pattern in patterns:
		if "/" in pattern:
			if isAddress(record["address"]) and ipaddress.ip_address(record["address"]) in ipaddress.ip_network(pattern, strict=False):
				return True
		elif any(fnmatch.fnmatchcase(name, pattern.lower()) for name in names):
			return True
	return False


def blockOf(ini, record):
	"""The block somebody put it in by hand, or the first one in settings.ini that fits."""
	return record["block"] or next((name for name, patterns in ini["blocks"] if fits(record, patterns)), "")


def listAll(ini, maxAge=0, now=None):
	"""Every known system, worst first: the record with state, days, old and path."""
	now = now or datetime.now(timezone.utc)
	rows, seen = [], {}
	for folder in folders(ini):
		for path in folder.glob("*.json") if folder.is_dir() else ():
			record = read(path)
			if record is None:
				continue
			if len(seen) >= MAX_SYSTEMS:
				raise gates.SettingsError("There are more than %d systems in the list." % MAX_SYSTEMS)
			last = moment(record["unreached"]["time"] if record["unreached"] else record["result"]["time"])
			if path.name not in seen or last > seen[path.name][0]:
				seen[path.name] = last, path, record
	for last, path, record in seen.values():
		age = now - moment(record["result"]["time"]) if record["result"] else None
		rows.append(dict(record, state=stateOf(record), chosen=record["block"], block=blockOf(ini, record), days=max(0, age.days) if age else None, old=bool(maxAge and age and age > timedelta(days=maxAge)), path=path))
	return sorted(rows, key=lambda row: (ORDER.index(row["state"]), row["system"].lower(), row["address"]))


def count(rows):
	return {state: sum(row["state"] == state for row in rows) for state in ORDER}


def summary(rows):
	counts = count(rows)
	return "%s: %d passed, %d passed with warnings, %d blocked, %d could not be checked" % (gates.plural(len(rows), "system"), counts[PASSED], counts[WARNINGS], counts[BLOCKED], counts[UNREACHED])


def forget(ini, name):
	"""Take one system off the list, by name or address. Its saved checks in the history stay."""
	rows = listAll(ini)
	found = [row for row in rows if name.lower() == row["address"].lower()] or [row for row in rows if name.lower() == row["system"].lower()]
	if not found:
		raise gates.SettingsError("The list has no system called %s." % name)
	if len(found) > 1:
		raise gates.SettingsError("More than one system is called %s. Give its address: %s." % (name, ", ".join(row["address"] or "(none)" for row in found)))
	remove(ini, found[0])


def remove(ini, row):
	for folder in folders(ini):
		(folder / row["path"].name).unlink(missing_ok=True)


def setBlock(ini, rows, name):
	"""Put systems in a block by hand. An empty name leaves it to settings.ini again."""
	for row in rows:
		record = read(row["path"])
		if record:
			put(row["path"], dict(record, block=name.strip()[:100]))


def family(row):
	"""The operating system without its version."""
	found = re.match(r"[^\d(,]+", row["result"]["os"]) if row["result"] else None
	return found.group(0).strip() if found and found.group(0).strip() else "Unknown"


# how the systems can be split up: what a person sees, and the function that names the group of one system
GROUPS = {
	"Block": lambda row: row["block"] or REST,
	"Kind": lambda row: KINDS.get(row["result"]["role"] if row["result"] else "", "Unknown"),
	"Operating system": family,
}


# ------------------------------------------------------------ reports
def forPrograms(row):
	"""One system as plain values. Columns are only added, never renamed."""
	result = row["result"] or {"os": "", "role": "", "time": "", "via": "", "gates": []}
	names = lambda status: [gate["name"] for gate in result["gates"] if gate["status"] == status]
	blocked, warned = names(gates.RED), names(gates.WARNING)
	return dict(zip(SYSTEM_COLUMNS, (
		row["state"], row["system"], row["address"], row["block"], result["os"], result["role"], result["time"], "" if row["days"] is None else row["days"], "yes" if row["old"] else "no", len(blocked), len(warned),
		"; ".join(blocked), "; ".join(warned), row["first"], row["last_passed"], result["via"], row["unreached"]["error"] if row["unreached"] else "")))


def cell(value):
	text = str(value)
	return outputs.safe(text if len(text) <= MAX_CELL else text[:MAX_CELL] + " (shortened)")


def openFindings(row):
	"""(gate, finding) for everything that is red or a warning in the newest result."""
	return [(gate, finding) for gate in (row["result"] or {"gates": []})["gates"] for finding in gate["findings"] if finding["severity"] in (gates.RED, gates.WARNING)]


def systemsCsv(rows):
	return outputs.csvText(SYSTEM_COLUMNS, [[cell(value) for value in forPrograms(row).values()] for row in rows])


def findingsCsv(rows):
	return outputs.csvText(FINDING_COLUMNS, [[cell(value) for value in (
		row["system"], row["address"], finding["severity"], gate["id"], gate["name"], finding["text"], "; ".join(finding["items"]), " / ".join(finding["fix"]), row["result"]["time"],
	)] for row in rows for gate, finding in openFindings(row)])


def md(text):
	"""Names and versions come from other systems, so nothing in them may turn into a table, a link or a tag."""
	return re.sub(r"([\\`*\[\]<>|#])", r"\\\1", " ".join(str(text).split()))


def markdown(rows, when):
	counts = count(rows)
	lines = ["# System readiness: all systems", "", "Made %s. The newest check of each system." % when.strftime("%Y-%m-%d %H:%M"), "", "**Confidential.** This lists what is wrong with your systems. Share it only with people who fix them.", "", "| Result | Systems |", "|---|---|"]
	lines += ["| %s | %d |" % (WORDS[state], counts[state]) for state in ORDER] + ["| All | %d |" % len(rows)]
	blocks = sorted({row["block"] for row in rows if row["block"]}, key=str.lower)
	if blocks:
		lines += ["", "## Blocks", "", "| Block | Systems | %s |" % " | ".join(WORDS[state] for state in ORDER), "|---|" + "---|" * (len(ORDER) + 1)]
		for name in blocks + [""] * any(not row["block"] for row in rows):
			part = [row for row in rows if row["block"] == name]
			lines.append("| %s | %d | %s |" % (md(name or REST), len(part), " | ".join(str(number) for number in count(part).values())))
	for state in ORDER:
		part = [row for row in rows if row["state"] == state]
		if not part:
			continue
		lines += ["", "## %s" % WORDS[state], "", "| System | Address | Operating system | Checked | %s |" % ("Why" if state == UNREACHED else "Last passed" if state in (PASSED, WARNINGS) else "Blocked by"), "|---|---|---|---|---|"]
		for row in part:
			whole = forPrograms(row)
			checked = whole["checked"][:16].replace("T", " ") + (" (old)" if row["old"] else "") if row["result"] else "Never"
			last = whole["error"].split("\n")[0] if state == UNREACHED else row["last_passed"][:16].replace("T", " ") if state != BLOCKED else whole["blocked"] or "Nothing was checked"
			lines.append("| %s |" % " | ".join(md(value) for value in (row["system"], row["address"], whole["os"], checked, last)))
	todo = [row for row in rows if openFindings(row)]
	if todo:
		lines += ["", "## What to fix"]
	for row in todo:
		lines += ["", "### %s" % md(row["system"] + (" (%s)" % row["address"] if row["address"] else ""))]
		for gate, finding in openFindings(row):
			lines += ["", "- **%s, %s:** %s" % ("Red" if finding["severity"] == gates.RED else "Warning", md(gate["name"]), md(finding["text"]))]
			lines += ["  - %s" % md(item) for item in finding["items"][:20]]
			if len(finding["items"]) > 20:
				lines.append("  - and %d more, see findings.csv" % (len(finding["items"]) - 20))
			lines += ["  %d. %s" % (number, md(step)) for number, step in enumerate(finding["fix"], 1)]
	return "\n".join(lines) + "\n"
