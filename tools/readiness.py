#!/usr/bin/env python3
# readiness: starts the window, walks a person through in a terminal with --guide, or runs without questions with --cli.
"""Checks a system against the gates in gates.json and writes a certificate when it passes.

--guide walks you through it in a terminal, one step at a time. --cli is for scripts.
Exit codes: 0 passed, 1 blocked, 2 couldn't run.
"""

import argparse
import atexit
import getpass
import json
import os
import random
import re
import shutil
import sys
import tempfile
import textwrap
import time
from datetime import datetime, timedelta
from pathlib import Path

import certificate
import crash_log
import azure
import cve_feed
import dashboard
import fixes
import gates
import fleet
import history
import network
import outputs
import platforms
import remote
import system_access
import systems

APP = "SystemReadiness"
MARKS = {gates.PASS: "PASS", gates.WARNING: "WARNING", gates.RED: "BLOCKED", gates.NA: "N/A"}
MAX_SCENARIO = 5_000_000


def loadScenario(path):
	"""A simulated system from a scenario file, with its own small CVE list when it brings records."""
	path = Path(path)
	if path.stat().st_size > MAX_SCENARIO:
		raise gates.SettingsError("The scenario file is too large.")
	data = json.loads(path.read_text(encoding="utf-8"))
	if "cveRecords" in data:
		folder = Path(tempfile.mkdtemp(prefix="readiness-sim-"))
		atexit.register(shutil.rmtree, folder, ignore_errors=True)
		data["cveList"] = str(cve_feed.sample(data["cveRecords"], data["cveDate"], folder / "cve.db"))
	return network.SimNetwork(data) if data.get("platform") == "network" else system_access.SimSystem(data)


def parseAnswers(texts, settings):
	"""gate.key=value pairs from the command line, checked against what the gates ask."""
	asked = {(gate["id"], q["key"]): q for gate in settings["gates"] for q in gates.questions(gate)}
	answers = {}
	for text in texts:
		place, mark, value = text.partition("=")
		ident, _, key = place.partition(".")
		question = asked.get((ident, key))
		if not mark or question is None:
			raise gates.SettingsError("Unknown answer \"%s\". Known: %s" % (place, ", ".join(".".join(k) for k in asked) or "none"))
		if question["kind"] in ("yesno", "check") and value not in ("yes", "no"):
			raise gates.SettingsError("%s has to be yes or no." % place)
		answers.setdefault(ident, {})[key] = value == "yes" if question["kind"] == "check" else value
	return answers


def askMissing(settings, system, answers, hints=False):
	"""Ask in the terminal for whatever wasn't given as --answer."""
	for gate in settings["gates"]:
		if not gate["enabled"] or not gates.applies(gate, system):
			continue
		given = answers.setdefault(gate["id"], {})
		for q in gates.questions(gate):
			if q["key"] in given or any(given.get(k) != v for k, v in q["when"].items()):
				continue
			if hints:
				say("\n" + q["hint"])
			if q["kind"] == "text":
				given[q["key"]] = input(q["text"] + ": ").strip()
				continue
			reply = ""
			while reply not in ("yes", "no", "y", "n"):
				reply = input(q["text"] + " (yes/no): ").strip().lower()
			given[q["key"]] = reply[0] == "y" if q["kind"] == "check" else "yes" if reply[0] == "y" else "no"


def say(text=""):
	"""Print wrapped to the terminal, keeping commands and links in one piece."""
	wide = max(50, min(100, shutil.get_terminal_size().columns - 2))
	for line in text.split("\n"):
		indent = " " * (len(line) - len(line.lstrip()))
		mark = re.match(r"(\s*\d+\. .*?:) ((?:sudo|systemctl|sc|netstat|ls) .+)$", line)
		if mark:
			# a command gets its own line, unwrapped, so it can be copied as it is
			command, _, rest = mark.group(2).partition("   ")
			print(textwrap.fill(mark.group(1), wide, subsequent_indent=indent + "   "))
			print("\n%s      %s\n" % (indent, command))
			if rest:
				print(indent + "   " + rest.strip())
			continue
		print(textwrap.fill(line, wide, subsequent_indent=indent + ("   " if indent else ""), break_long_words=False, break_on_hyphens=False) if line else "")


def given(args, settings, system):
	"""Answers from settings.ini, then the ones from the command line, which win."""
	name = system.hostname() if args.ini["answers"] else ""
	return parseAnswers(outputs.answersFor(args.ini, name) + args.answer, settings)


def show(result):
	print("%s\n%s\n" % (result["system"], result["os"]))
	for gate in result["gates"]:
		print("%-8s %s: %s" % (MARKS[gate["status"]], gate["name"], gate["summary"]))
	for gate in result["gates"]:
		if gate["findings"]:
			print("\n" + "-" * 60)
			say(gates.explain(gate))
	if any(gate["status"] in (gates.RED, gates.WARNING) for gate in result["gates"]):
		print()
		say(fixes.ADMIN)
	print("\n" + ("PASSED" if result["passed"] else "BLOCKED: no certificate"))


def remember(result, args, system):
	if args.no_save:
		return
	trouble = systems.quietly(systems.remember, args.ini, result, systems.addressOf(system, result))
	if trouble:
		print(trouble, file=sys.stderr)
	try:
		paths, trouble = outputs.deliver(args.ini, result)
		for path in paths:
			tell(args, "Saved: %s" % path)
		if trouble:
			print(trouble, file=sys.stderr)
	except OSError as error:
		crash_log.record("The run couldn't be saved to the history", error)
		print("This run couldn't be saved to the history: %s" % error, file=sys.stderr)


def tell(args, text):
	"""Everything meant for a person. With --json - only the JSON goes to the output."""
	if args.json != "-":
		print(text)


def check(settings, system, answers):
	return gates.run(settings, system, answers, lambda number, total, gate: print("  Checking %d of %d: %s" % (number, total, gate["name"]), file=sys.stderr), lambda text: print("  " + text, file=sys.stderr))


def saveInto(result, target, force):
	"""Write the certificate to a file or folder. Returns its path."""
	target = Path(target)
	if target.is_dir():
		target = target / certificate.fileName(result)
	if target.exists() and not force:
		raise gates.SettingsError("%s already exists. Add --force to replace it." % target)
	return certificate.save(result, target)


def guide(args, settings, system):
	"""The walk-through: questions, checks, then every problem one at a time, until it passes or the person stops."""
	info = system_access.facts(system)
	say("\nSYSTEM READINESS\n%s, %s" % (info["hostname"], info["os"]))
	if system.simulated:
		say("SIMULATION: this is a made-up system, not this computer.")
	if system.via:
		say("Checked over %s." % system.via)
	say("\nHere's how this goes. I ask a question or two, check this system, then take you through anything that needs fixing, one step at a time. The tool only looks. You run the fixes, in a second terminal, so you see exactly what changes.")
	if system.network:
		say("\nThis is a network device or cloud appliance. The tool only types commands that look, and changes nothing.")
	elif not system.windows and not system.isAdmin() and system.via:
		say("\nYou didn't sign in as root there. That's fine, almost everything works. Only the CrowdStrike health check gets skipped.")
	elif not system.windows and not system.isAdmin():
		say("\nYou're not root. That's fine, almost everything works. Only the CrowdStrike health check gets skipped. Want that too? Stop with Ctrl+C and start again with sudo.")
	answers = given(args, settings, system)
	askMissing(settings, system, answers, hints=True)
	while True:
		print()
		result = check(settings, system, answers)
		print()
		for gate in result["gates"]:
			say("  %-8s %s" % (MARKS[gate["status"]], gate["name"]))
		remember(result, args, system)
		order = [g for g in result["gates"] if g["status"] == gates.RED] + [g for g in result["gates"] if g["status"] == gates.WARNING]
		if result["passed"]:
			say("\nIt passes. Nice work.")
			path = saveInto(result, args.certificate or ".", True)
			say("Your certificate: %s" % Path(path).resolve())
		if order:
			say("\n%s to look at. %s" % (gates.plural(len(order), "gate"), fixes.ADMIN))
		for number, gate in enumerate(order, 1):
			print("\n" + "=" * 60)
			say("%d of %d, %s" % (number, len(order), "this blocks the certificate" if gate["status"] == gates.RED else "only a warning"))
			say(gates.explain(gate))
			if input("\nPress Enter for the next one, or q to stop: ").strip().lower() == "q":
				return 0 if result["passed"] else 1
		if not order or input("\nFixed something? Press Enter to check again, or q to stop: ").strip().lower() == "q":
			return 0 if result["passed"] else 1
		# the Cloudflare setup may be done by now, so its answers are asked again unless they were given up front
		answers = given(args, settings, system)
		askMissing(settings, system, answers)


def terminal(args):
	if args.update_cves:
		print("This contacts nvd.nist.gov and www.cisa.gov.")
		found = cve_feed.update(gates.feedTarget(), network=True)
		print("%d CVEs, dated %s" % (found["count"], found["date"].date()))
		return 0
	if args.import_cves:
		found = cve_feed.importList(args.import_cves, gates.feedTarget())
		print("%d CVEs, dated %s" % (found["count"], found["date"].date()))
		return 0
	if args.collect:
		return overview(args)
	if args.systems or args.export or args.add_reports or args.forget:
		return listSystems(args)
	if args.open:
		result, pdf = history.decode(history.read(args.open))
		if args.json:
			writeJson(args, outputs.forPrograms(result))
		if args.json != "-":
			show(result)
		if args.certificate and pdf:
			tell(args, "Certificate: %s" % certificate.write(pdf, Path(args.certificate) / certificate.fileName(result) if Path(args.certificate).is_dir() else args.certificate))
		return 0 if result["passed"] else 1
	if args.scheduled:
		return scheduled(args)
	if args.find_azure:
		return findAzure(args)
	settings, _ = gates.load(args.config)
	secrets = network.Secrets(askSecret(args))
	if args.devices and not args.device:
		return several(args, settings, secrets)
	try:
		system = loadScenario(args.simulate) if args.simulate else oneDevice(args, secrets) if args.device or args.azure else remote.open(args.remote, args.user) if args.remote else system_access.RealSystem()
	except remote.ConnectError as error:
		place = args.device or args.azure or args.remote
		missed(args, [(place, args.azure if args.azure and not args.device else place, str(error))])
		raise
	try:
		return guide(args, settings, system) if args.guide else script(args, settings, system)
	finally:
		system.close()


def missed(args, those, listed=False):
	"""Systems that couldn't be reached count in the list too."""
	trouble = "" if args.no_save else systems.quietly(systems.rememberMissed, args.ini, those, listed)
	if trouble:
		print(trouble, file=sys.stderr)


def askSecret(args):
	"""How a missing key or password is asked for: hidden, in this terminal, or not at all when nobody is there."""
	if args.json == "-" or sys.stdin is None or not sys.stdin.isatty():
		return lambda text: ""
	return lambda text: getpass.getpass(text + ": ")


def oneDevice(args, secrets):
	"""--device names an address, or an entry of the list when --devices is there too."""
	if args.devices:
		found = [entry for entry in network.loadList(args.devices) if entry["name"].lower() == args.device.lower()]
		if not found:
			raise gates.SettingsError("%s has no device called %s." % (args.devices, args.device))
		return network.open(found[0], secrets)
	given = {"host": args.device or "", "kind": args.kind, "via": args.via, "user": args.user, "fingerprint": args.fingerprint, "azure": args.azure or ""}
	return network.open(network.cleanEntry(args.device or args.azure.split("/")[-1], given), secrets)


def several(args, settings, secrets):
	"""Every device in a list, one after the other. One that can't be reached doesn't stop the rest, but it does count."""
	entries = network.loadList(args.devices)
	results, trouble = [], []
	if args.certificate and not Path(args.certificate).is_dir():
		raise gates.SettingsError("With --devices, --certificate has to be a folder that exists.")
	for number, entry in enumerate(entries, 1):
		print("%d of %d: %s" % (number, len(entries), entry["name"]), file=sys.stderr)
		system = None
		try:
			system = network.open(entry, secrets)
			result = check(settings, system, given(args, settings, system))
			if system.device:
				# the CVE list is fresh now or can't be reached. Either way once is enough
				gates.mayDownload = False
		except (remote.ConnectError, system_access.ConnectionLost) as error:
			crash_log.record("%s couldn't be checked" % entry["name"], error)
			trouble.append({"system": entry["name"], "error": str(error)})
			missed(args, [(entry["name"], entry["host"] or entry["azure"], str(error))], listed=True)
			tell(args, "%-8s %s: %s" % ("NO CHECK", entry["name"], str(error).split("\n")[0]))
			continue
		finally:
			if system:
				system.close()
		results.append(result)
		tell(args, "%-8s %s, %s%s" % ("PASSED" if result["passed"] else "BLOCKED", result["system"], result["os"], "" if result["passed"] else ": " + ", ".join(outputs.forPrograms(result)["blocked"])))
		remember(result, args, system)
		if args.certificate and result["passed"]:
			try:
				tell(args, "Certificate: %s" % saveInto(result, args.certificate, args.force))
			except gates.SettingsError as error:
				tell(args, "No certificate for %s: %s" % (entry["name"], error))
	if args.json:
		writeJson(args, {"results": [outputs.forPrograms(result) for result in results], "unreached": trouble})
	tell(args, "%d passed, %d blocked, %d couldn't be checked" % (sum(result["passed"] for result in results), sum(not result["passed"] for result in results), len(trouble)))
	return 2 if trouble else 0 if all(result["passed"] for result in results) else 1


def findAzure(args):
	"""Write a list of the appliances this account can see in Azure."""
	target = Path(args.find_azure)
	if target.exists() and not args.force:
		raise gates.SettingsError("%s already exists. Add --force to replace it." % target)
	found, trouble = azure.discover(azure.Client(), lambda text: print("  " + text, file=sys.stderr))
	for line in trouble:
		print("Not read: " + line, file=sys.stderr)
	if not found:
		print("No appliances found. The account needs the Reader role on the subscriptions.")
		return 2 if trouble else 0
	target.write_text(azure.asList(found), encoding="utf-8")
	print("%s in %s. Check them with --devices %s" % (gates.plural(len(found), "appliance"), target, target))
	return 2 if trouble else 0


def writeJson(args, value):
	text = json.dumps(value, indent="\t", ensure_ascii=args.json == "-") + "\n"
	if args.json == "-":
		sys.stdout.write(text)
		return
	if Path(args.json).exists() and not args.force:
		raise gates.SettingsError("%s already exists. Add --force to replace it." % args.json)
	Path(args.json).write_text(text, encoding="utf-8")


def script(args, settings, system):
	answers = given(args, settings, system)
	if args.json != "-" and sys.stdin is not None and sys.stdin.isatty():
		try:
			askMissing(settings, system, answers)
		except EOFError:
			# Windows calls an empty input a terminal too. What isn't answered is reported as not answered
			print()
	result = check(settings, system, answers)
	if args.json:
		# first, so nothing that goes wrong while showing the result can cost the report
		writeJson(args, outputs.forPrograms(result))
	if args.json != "-":
		show(result)
	remember(result, args, system)
	if args.certificate and result["passed"]:
		tell(args, "Certificate: %s" % saveInto(result, args.certificate, args.force))
	return 0 if result["passed"] else 1


def scheduled(args):
	"""A run without a person: Group Policy, a scheduled task, cron or a management tool starts it, settings.ini says the rest."""
	ini = args.ini
	last = outputs.lastRun()
	if not args.now and ini["min_hours_between"] and last and datetime.now().astimezone() - last < timedelta(hours=ini["min_hours_between"]):
		print("The last run was at %s, so there's nothing to do yet." % last.strftime("%Y-%m-%d %H:%M"))
		return 0
	if not args.now and ini["max_delay_minutes"]:
		wait = random.uniform(0, ini["max_delay_minutes"] * 60)
		print("Starting in %d seconds." % wait, flush=True)
		time.sleep(wait)
	try:
		settings, _ = gates.load(args.config)
		system = loadScenario(args.simulate) if args.simulate else system_access.RealSystem()
		result = check(settings, system, given(args, settings, system))
		outputs.deliverWaiting(ini)
		paths, trouble = outputs.deliver(ini, result)
		outputs.rememberLast(result, paths)
		remembered = systems.quietly(systems.remember, ini, result)
	except Exception as error:
		# whoever collects the results has to see that this one failed
		outputs.rememberTrouble(str(error) if isinstance(error, gates.SettingsError) else crash_log.explain(error))
		raise
	if args.json:
		writeJson(args, outputs.forPrograms(result))
	tell(args, "%s: %s" % (result["system"], "passed" if result["passed"] else "blocked by " + ", ".join(outputs.forPrograms(result)["blocked"])))
	for path in paths:
		tell(args, "Saved: %s" % path)
	if remembered:
		print(remembered, file=sys.stderr)
	if trouble:
		print(trouble + " The report waits on this system and goes out with the next run.", file=sys.stderr)
	return 0 if result["passed"] else 1


def overview(args):
	expected = fleet.expectedFrom(args.expected) if args.expected else ()
	rows, unreadable, paths = fleet.write(args.collect, args.to or ".", expected, args.max_age)
	for state, word in fleet.WORDS.items():
		print("%-15s %d" % (word, sum(row["state"] == state for row in rows)))
	if unreadable:
		print("%s couldn't be read, see the error log" % gates.plural(unreadable, "file"))
	for path in paths:
		print("Saved: %s" % path)
	return 0 if rows and all(row["state"] == "passed" for row in rows) else 1


def listSystems(args):
	"""The list of every system checked so far: add reports to it, take one off, write the reports, show it."""
	if args.add_reports:
		added, unreadable = systems.addReports(args.ini, args.add_reports)
		tell(args, "%s added to the list" % gates.plural(added, "report"))
		if unreadable:
			print("%s couldn't be read, see the error log" % gates.plural(unreadable, "file"), file=sys.stderr)
	if args.forget:
		systems.forget(args.ini, args.forget)
		tell(args, "%s is off the list. Its saved checks are still there." % args.forget)
	rows = systems.listAll(args.ini, args.max_age)
	if args.export:
		for path in dashboard.export(rows, args.export, args.force):
			tell(args, "Saved: %s" % path)
	if args.json:
		writeJson(args, {"format": "system-readiness-systems", "version": 1, "systems": [systems.forPrograms(row) for row in rows]})
	if args.systems:
		for row in rows:
			whole = systems.forPrograms(row)
			tell(args, "%-21s %-10s %s%s%s" % (systems.WORDS[row["state"]], whole["checked"][:10] or "never", row["system"], " (%s)" % row["address"] if row["address"] else "", ": " + whole["blocked"] if whole["blocked"] else ""))
	tell(args, systems.summary(rows))
	return 0 if rows and all(row["state"] in (systems.PASSED, systems.WARNINGS) and not row["old"] for row in rows) else 1


def parse():
	parser = argparse.ArgumentParser(prog="readiness", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
	parser.add_argument("--cli", action="store_true", help="run in the terminal, for servers without a screen")
	parser.add_argument("--guide", action="store_true", help="walk through the checks and fixes in the terminal, step by step")
	parser.add_argument("--open", metavar="FILE", help="show a saved check from the history folder. With --certificate, also write its certificate")
	parser.add_argument("--no-save", action="store_true", help="don't keep this run in the history folder")
	parser.add_argument("--answer", action="append", default=[], metavar="GATE.KEY=VALUE", help="answer a question up front, for example cloudflare.facing=no")
	parser.add_argument("--certificate", metavar="PATH", help="with --cli: write the certificate to this file or folder when the system passes")
	parser.add_argument("--json", metavar="FILE", help="with --cli: write the full result as JSON. With - as the file, only JSON goes to the output and nothing is asked")
	parser.add_argument("--settings", metavar="FILE", help="use this settings.ini instead of the one beside the tool")
	parser.add_argument("--scheduled", action="store_true", help="run unattended, for Group Policy, a scheduled task or cron. settings.ini says where the reports go")
	parser.add_argument("--now", action="store_true", help="with --scheduled: don't wait and don't skip")
	parser.add_argument("--collect", metavar="FOLDER", help="make one overview (CSV and web page) of every report in a folder, then stop")
	parser.add_argument("--to", metavar="FOLDER", help="with --collect: where the overview goes")
	parser.add_argument("--max-age", type=int, default=0, metavar="DAYS", help="with --collect, --systems or --export: call a report old after this many days")
	parser.add_argument("--expected", metavar="FILE", help="with --collect: a list of system names, one per line. The ones without a report show up as such")
	parser.add_argument("--systems", action="store_true", help="show every system this tool has checked, with its newest result, then stop")
	parser.add_argument("--export", metavar="FOLDER", help="write the dashboard page, systems.csv, findings.csv and systems.md to a folder, then stop")
	parser.add_argument("--add-reports", metavar="FOLDER", help="add every saved check in a folder to the list of systems, for example the reports from Group Policy")
	parser.add_argument("--forget", metavar="NAME", help="take one system off the list, by its name or address")
	parser.add_argument("--force", action="store_true", help="replace files that already exist")
	parser.add_argument("--config", metavar="FILE", help="use this settings file instead of gates.json")
	parser.add_argument("--simulate", metavar="FILE", help="check a made-up system from a scenario file instead of this one")
	parser.add_argument("--remote", metavar="HOST", help="check another system by host name or IP address, over SSH or PowerShell remoting. Also user@host and host:port")
	parser.add_argument("--user", metavar="NAME", default="", help="with --remote or --device: the account to sign in with there")
	parser.add_argument("--device", metavar="HOST", help="check a network device or appliance by host name or IP address. With --devices: the name of one entry in that list")
	parser.add_argument("--kind", metavar="MAKE", default="auto", choices=["auto", *platforms.KINDS], help="with --device: what it is, one of %(choices)s. auto works over SSH and SNMP")
	parser.add_argument("--via", metavar="WAYS", default="", help="with --device: how to reach it: api, ssh or snmp, or several with commas, best first")
	parser.add_argument("--fingerprint", metavar="SHA256", default="", help="with --device: the certificate of its API that you compared and trust")
	parser.add_argument("--azure", metavar="RESOURCE-ID", help="also look at this device from the Azure side. Without --device: only from there")
	parser.add_argument("--devices", metavar="FILE", help="check every device in a list, see devices.example.ini")
	parser.add_argument("--find-azure", metavar="FILE", help="write a list of the appliances, firewalls and gateways in your Azure subscriptions, then stop")
	parser.add_argument("--update-cves", action="store_true", help="download the CVE list (contacts nvd.nist.gov and www.cisa.gov), then stop")
	parser.add_argument("--import-cves", metavar="FILE", help="load a CVE list made on another computer, then stop")
	return parser.parse_args()


def complain(args, error):
	"""Exit code 2 always says why, also to a program."""
	if args.json == "-":
		writeJson(args, outputs.troubleForPrograms(str(error)))
	print("Couldn't run: %s" % error, file=sys.stderr)
	return 2


def tellInWindow(error):
	import ctypes
	ctypes.windll.user32.MessageBoxW(None, str(error), "System Readiness", 0x10)
	return 2


def main():
	args = parse()
	for stream in (sys.stdout, sys.stderr):
		if stream is not None:
			# a program name in another alphabet mustn't stop a run whose output goes to a file
			stream.reconfigure(errors="replace") if stream.isatty() else stream.reconfigure(encoding="utf-8", errors="replace")
	busy = args.cli or args.guide or args.open or args.update_cves or args.import_cves or args.scheduled or args.collect or args.systems or args.export or args.add_reports or args.forget or args.json == "-" or args.device or args.devices or args.azure or args.find_azure
	try:
		args.ini = outputs.load(args.settings)
		if args.ini["log_folder"]:
			crash_log.install(APP, folder=args.ini["log_folder"])
		args.config = args.config or args.ini["gates"] or None
		gates.sharedList, gates.mayDownload = args.ini["cve_list"] or None, args.ini["download_cves"]
	except gates.SettingsError as error:
		crash_log.record("settings.ini couldn't be used", error)
		if args.scheduled:
			outputs.rememberTrouble(str(error))
		return complain(args, error) if busy or sys.stderr is not None else tellInWindow(error)
	if busy:
		try:
			return terminal(args)
		except (gates.SettingsError, cve_feed.FeedError, history.RecordError, remote.ConnectError, system_access.ConnectionLost) as error:
			crash_log.record("The run couldn't start or finish", error)
			return complain(args, error)
		except (KeyboardInterrupt, EOFError):
			print("\nStopped before the end.", file=sys.stderr)
			return 2
		except Exception as error:
			crash_log.record("The run stopped", error)
			return complain(args, crash_log.explain(error))
	if os.name != "nt" and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
		print("There's no screen to open a window on. Add --guide to be walked through it in the terminal.", file=sys.stderr)
		return 2
	try:
		import window
	except ImportError as error:
		crash_log.record("This Python has no window support", error)
		print("This Python can't open windows. Add --guide to be walked through it in the terminal.", file=sys.stderr)
		return 2
	return window.start(args, loadScenario(args.simulate) if args.simulate else system_access.RealSystem())


if __name__ == "__main__":
	crash_log.install(APP)
	sys.exit(crash_log.run(APP, main))
