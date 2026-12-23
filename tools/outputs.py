#!/usr/bin/env python3
# outputs: reads settings.ini and writes what it asks for. The gates themselves are in gates.json.
"""settings.ini beside the tool comes first, then the one in the user's folder. Without either, the standard settings apply.
Files are written straight to their place, not renamed into it, so a drop folder that only allows adding files works too.
"""

import configparser
import csv
import fnmatch
import io
import ipaddress
import json
import os
import re
from datetime import datetime
from pathlib import Path

import certificate
import crash_log
import gates
import history

FORMAT = "system-readiness-result"
FORMAT_VERSION = 1
FORMATS = {"base64": ".txt", "json": ".json", "csv": ".csv", "certificate": ".pdf", "fixlist": ".pdf"}
KNOWN = {"output": {"folder", "formats", "name", "local_copy", "log_folder", "keep_systems", "systems_folder"}, "run": {"gates", "cve_list", "download_cves", "max_delay_minutes", "min_hours_between"}}
STANDARD = {"folder": "", "formats": ["base64"], "name": "{system}-{date}-{time}", "local_copy": False, "log_folder": "", "keep_systems": True, "systems_folder": "", "gates": "", "cve_list": "", "download_cves": True, "max_delay_minutes": 0, "min_hours_between": 0, "answers": [], "blocks": []}
MAX_FILE = 1_000_000
MAX_FIX = 6000


def settingsPath():
	places = (gates.HOME / "settings.ini", gates.userFolder() / "settings.ini")
	return next((path for path in places if path.is_file()), None)


def load(path=None):
	"""The settings as a dict. A typing error stops the run: a report that silently goes nowhere is worse."""
	settings = dict(STANDARD, answers=[], blocks=[])
	path = Path(path) if path else settingsPath()
	if path is None:
		return settings
	try:
		if path.stat().st_size > MAX_FILE:
			raise gates.SettingsError("%s is too large to be a settings file." % path)
		parser = configparser.ConfigParser(interpolation=None, delimiters=("=",), comment_prefixes=(";", "#"), strict=True)
		parser.optionxform = str
		parser.read_string(path.read_text(encoding="utf-8-sig"), str(path))
	except (OSError, UnicodeDecodeError, configparser.Error) as error:
		raise gates.SettingsError("%s cannot be read: %s" % (path, " ".join(str(error).split()))) from error

	def bad(key, need):
		return gates.SettingsError("%s: %s has to be %s." % (path, key, need))

	for section in parser.sections():
		rows = dict(parser.items(section))
		if section == "answers" or section.startswith("answers "):
			if rows:
				settings["answers"].append((section[8:].strip() or "*", {key.strip(): value.strip() for key, value in rows.items()}))
			continue
		if section == "blocks":
			for name, value in rows.items():
				patterns = [part.strip() for part in value.split(",") if part.strip()]
				try:
					for part in patterns:
						if "/" in part:
							ipaddress.ip_network(part, strict=False)
					if not patterns:
						raise ValueError("empty")
				except ValueError as error:
					raise bad("block " + name, "names such as web* or networks such as 10.1.0.0/16, with commas between") from error
				settings["blocks"].append((name.strip()[:100], patterns))
			continue
		if section not in KNOWN:
			raise gates.SettingsError("%s: there is no section [%s]. Known: output, run, answers, blocks." % (path, section))
		for key, value in rows.items():
			value = value.strip()
			if key not in KNOWN[section]:
				raise gates.SettingsError("%s: [%s] has no setting called %s. Known: %s." % (path, section, key, ", ".join(sorted(KNOWN[section]))))
			if key in ("folder", "log_folder", "systems_folder", "gates", "cve_list"):
				settings[key] = os.path.expandvars(value)
			elif key in ("local_copy", "download_cves", "keep_systems"):
				if value.lower() not in ("yes", "no"):
					raise bad(key, "yes or no")
				settings[key] = value.lower() == "yes"
			elif key in ("max_delay_minutes", "min_hours_between"):
				if not re.fullmatch(r"\d{1,4}", value):
					raise bad(key, "a whole number from 0 to 9999")
				settings[key] = int(value)
			elif key == "formats":
				settings[key] = [part.strip().lower() for part in value.split(",") if part.strip()]
				if not settings[key] or set(settings[key]) - set(FORMATS):
					raise bad(key, "one or more of %s" % ", ".join(FORMATS))
			elif key == "name":
				if not value or re.search(r"[\\/:*?\"<>|]", value) or set(re.findall(r"\{(.*?)\}", value)) - {"system", "date", "time", "result"} or "{system}" not in value:
					raise bad(key, "a file name with {system} in it, and optionally {date}, {time} and {result}")
				settings[key] = value
	return settings


def answersFor(settings, system):
	"""gate.question=value texts for one system, ready for readiness.parseAnswers()."""
	found = {}
	for pattern, rows in settings["answers"]:
		if fnmatch.fnmatchcase(system.lower(), pattern.lower()):
			found.update(rows)
	return ["%s=%s" % row for row in found.items()]


# ------------------------------------------------------------ what programs read
def forPrograms(result):
	"""The result with the fields a script needs up front. The format only grows: fields are not renamed or removed within a version."""
	names = lambda status: [gate["name"] for gate in result["gates"] if gate["status"] == status]
	return dict({
		"format": FORMAT, "version": FORMAT_VERSION, "tool": crash_log.version(), "status": "passed" if result["passed"] else "blocked", "exit_code": 0 if result["passed"] else 1,
		"blocked": names(gates.RED), "warned": names(gates.WARNING),
	}, **result)


def troubleForPrograms(text):
	return {"format": FORMAT, "version": FORMAT_VERSION, "tool": crash_log.version(), "status": "error", "exit_code": 2, "error": text}


def flat(result, record=""):
	"""One level of plain values, for tools that cannot handle lists, such as a workflow step."""
	fix = "\n\n".join(gates.explain(gate) for gate in result["gates"] if gate["status"] == gates.RED)
	whole = forPrograms(result)
	return {
		"status": whole["status"], "passed": result["passed"], "system": result["system"], "os": result["os"], "checked_at": result["time"],
		"blocked_count": len(whole["blocked"]), "warning_count": len(whole["warned"]), "blocked": ", ".join(whole["blocked"]), "warnings": ", ".join(whole["warned"]),
		"fix": fix[:MAX_FIX] + ("\n(shortened, the full list is in the report)" if len(fix) > MAX_FIX else ""), "report": record,
	}


def table(result):
	"""(headings, values) of one line for a spreadsheet."""
	whole = forPrograms(result)
	row = [("System", result["system"]), ("Operating system", result["os"]), ("Checked", result["time"]), ("Result", whole["status"]), ("Blocked", "; ".join(whole["blocked"])), ("Warnings", "; ".join(whole["warned"])), ("Reached over", result["via"])]
	row += [(gate["name"], gate["status"]) for gate in result["gates"]]
	return [name for name, _ in row], [safe(value) for _, value in row]


def safe(value):
	"""A spreadsheet runs text that starts like a formula, so that gets a quote in front."""
	return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def csvText(headings, rows):
	out = io.StringIO()
	writer = csv.writer(out, lineterminator="\r\n")
	writer.writerow([safe(name) for name in headings])
	writer.writerows(rows)
	return "\ufeff" + out.getvalue()


# ------------------------------------------------------------ writing
def content(kind, result):
	"""Bytes for one format, or None when it does not apply to this result."""
	if kind == "base64":
		return (history.encode(result) + "\n").encode("ascii")
	if kind == "json":
		return (json.dumps(forPrograms(result), indent="\t", ensure_ascii=False) + "\n").encode("utf-8")
	if kind == "csv":
		headings, row = table(result)
		return csvText(headings, [row]).encode("utf-8")
	if kind == "certificate":
		return certificate.build(result) if result["passed"] else None
	return None if result["passed"] else certificate.fixList(result)


def baseName(pattern, result):
	when = datetime.fromisoformat(result["time"])
	system = re.sub(r"[^A-Za-z0-9._-]+", "-", result["system"]).strip("-.")[:80] or "system"
	name = pattern.format(system=system, date=when.strftime("%Y%m%d"), time=when.strftime("%H%M%S"), result="passed" if result["passed"] else "blocked")
	return ("SIMULATED-" if result["simulated"] else "") + name


def put(folder, name, data):
	folder = Path(folder)
	for attempt in (1, 2):
		try:
			with open(folder / name, "wb") as out:
				out.write(data)
			return folder / name
		except FileNotFoundError:
			if attempt == 2:
				raise
			folder.mkdir(parents=True, exist_ok=True)


def machineFolder():
	"""Where an unattended run keeps its last result and reports it could not deliver yet."""
	if os.name == "nt":
		return Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "SystemReadiness"
	return Path("/var/lib/system-readiness") if os.geteuid() == 0 else gates.userFolder()


def deliver(settings, result):
	"""Write every format to the report folder. Returns (paths, trouble or "")."""
	if not settings["folder"]:
		paths = [history.save(result)] if "base64" in settings["formats"] else []
		others = [kind for kind in settings["formats"] if kind != "base64"]
		folder = paths[0].parent if paths else history.writable()
	else:
		paths, others, folder = [], settings["formats"], Path(settings["folder"])
	name, trouble = baseName(settings["name"], result), ""
	for kind in others:
		data = content(kind, result)
		if data is None:
			continue
		file = name + ("-fix-list" if kind == "fixlist" else "") + FORMATS[kind]
		try:
			paths.append(put(folder, file, data))
		except OSError as error:
			crash_log.record("A report could not be written to %s" % folder, error)
			trouble = "The report folder %s could not be written to (%s)." % (folder, error.strerror or type(error).__name__)
			paths.append(put(machineFolder() / "waiting", file, data))
	if settings["folder"] and settings["local_copy"]:
		paths.append(history.save(result))
	return paths, trouble


def deliverWaiting(settings):
	"""Reports from runs when the share was out of reach."""
	if not settings["folder"]:
		return
	for path in sorted((machineFolder() / "waiting").glob("*")):
		try:
			put(settings["folder"], path.name, path.read_bytes())
			path.unlink()
		except OSError as error:
			crash_log.record("A waiting report could not be delivered", error)
			return


def rememberLast(result, paths):
	"""last.json: one flat line that management tools can pick up."""
	line = json.dumps(flat(result, str(paths[0]) if paths else ""), ensure_ascii=True, separators=(",", ":"))
	return put(machineFolder(), "last.json", line.encode("ascii") + b"\n")


def rememberTrouble(text):
	line = {"status": "error", "passed": False, "system": "", "os": "", "checked_at": datetime.now().astimezone().isoformat(timespec="seconds"), "blocked_count": 0, "warning_count": 0, "blocked": "", "warnings": "", "fix": text[:MAX_FIX], "report": ""}
	return put(machineFolder(), "last.json", json.dumps(line, separators=(",", ":")).encode("ascii") + b"\n")


def lastRun():
	"""When the last unattended run finished without trouble, or None."""
	try:
		last = json.loads((machineFolder() / "last.json").read_text(encoding="utf-8"))
		return datetime.fromisoformat(last["checked_at"]) if last["status"] in ("passed", "blocked") else None
	except (OSError, ValueError, KeyError, TypeError):
		return None
