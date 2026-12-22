#!/usr/bin/env python3
# gates: the settings file, the kinds of gate, and the run that decides whether a system passes.
"""A gate is an entry in gates.json. Its `type` picks one of the kinds in TYPES, its `severity` says what a failure does:
red blocks the certificate, warning is printed on it. A gate that can't be checked counts as failed, never as passed.
"""

import copy
import ipaddress
import json
import os
import re
import shutil
import sqlite3
from datetime import date, timedelta
from pathlib import Path

import crash_log
import cve_feed
import fixes
import network_gates
import software
import system_access
from common import NA, NOTE, PASS, RED, WARNING, CantTell, option, plural, some

TOOLS = Path(__file__).resolve().parent
HOME = TOOLS.parent
SETTINGS_VERSION = 1
MAX_SETTINGS = 1_000_000
MAX_GATES = 100
MAX_TEXT = 500
MAX_LINES = 500
RANK = {NOTE: 0, WARNING: 1, RED: 2}
RECENT_YEARS = 3


class SettingsError(Exception):
	"""A problem with gates.json, worded for the person."""


# ------------------------------------------------------------ kinds of gate and their settings
STOPPED = option("stoppedSeverity", "Installed but not running", "severity", WARNING)
TYPES = {
	"agent": {"label": "Agent or service", "options": [
		option("windowsServices", "Windows service names (any one counts)", "lines", []),
		option("linuxServices", "Linux service names (any one counts)", "lines", []),
		option("windowsPaths", "Windows files or folders that show it's installed", "lines", []),
		option("linuxPaths", "Linux files or folders that show it's installed", "lines", []),
		STOPPED,
	]},
	"crowdstrike": {"label": "CrowdStrike Falcon sensor", "options": [
		option("stoppedSeverity", "Installed but not running", "severity", RED),
		option("healthSeverity", "Running, but reduced functionality or no agent ID (Linux, needs root)", "severity", RED),
	]},
	"os_updates": {"label": "System updates", "options": [
		option("otherSeverity", "Updates waiting that aren't security updates", "severity", WARNING),
		option("restartSeverity", "Restart needed to finish updates", "severity", RED),
		option("supportSeverity", "Operating system out of support", "severity", RED),
		option("extendedSupport", "Paid extended support is in place (ESU, ELS, LTSS, Pro)", "yesno", False),
		option("maxAgeDays", "Oldest acceptable package list, in days (Linux)", "number", 7, low=1, high=90),
	]},
	"cve_scan": {"label": "Known CVEs in installed software", "options": [
		option("autoUpdate", "Download the newest CVE list before checking (Windows)", "yesno", True),
		option("maxAgeDays", "Oldest acceptable CVE list, in days", "number", 7, low=1, high=90),
		option("minScore", "Lowest CVSS score that counts (0 = every CVE)", "number", 0, low=0, high=10),
		option("unmatchedSeverity", "Programs that aren't in the CVE list", "severity", WARNING),
		option("openSeverity", "Recent CVEs with no fixed version named, or disputed", "severity", WARNING),
		option("accepted", "Accepted CVEs, one per line: CVE number, then the reason", "lines", []),
	]},
	"cloudflare": {"label": "Cloudflare for internet-facing systems", "options": [
		option("unverifiedSeverity", "Said to be done, but couldn't be confirmed", "severity", WARNING),
	]},
	"software": {"label": "Program installed (Windows) or package (Linux)", "options": [
		option("programName", "Program name starts with, or exact package name", "text", "", required=True),
		option("minVersion", "Lowest acceptable version (empty = any)", "text", ""),
		option("mustBe", "It has to be", "choice", "present", choices=["present", "absent"]),
	]},
	"file": {"label": "File or folder", "options": [
		option("windowsPaths", "Windows paths (any one counts)", "lines", []),
		option("linuxPaths", "Linux paths (any one counts)", "lines", []),
		option("mustBe", "It has to be", "choice", "present", choices=["present", "absent"]),
	]},
	"port": {"label": "Local network port", "options": [
		option("port", "TCP port on this computer", "number", 443, low=1, high=65535),
		option("mustBe", "It has to be", "choice", "closed", choices=["open", "closed"]),
	]},
	"registry": {"label": "Windows registry value", "options": [
		option("key", "Key under HKEY_LOCAL_MACHINE", "text", "", required=True),
		option("valueName", "Value name", "text", "", required=True),
		option("expected", "Expected value", "text", ""),
	]},
	"question": {"label": "Question to the person", "options": [
		option("question", "Question", "text", "", required=True),
		option("expected", "Answer that passes", "choice", "yes", choices=["yes", "no"]),
	]},
}
WHY = {
	"crowdstrike": "No sensor, no alarm. An attacker can sit on an unwatched system for weeks and nobody gets the call.",
	"os_updates": "WannaCry spread in 2017 through a hole Microsoft had patched two months earlier. The systems it hit just hadn't installed the update.",
	"cve_scan": "Attackers read the same CVE list we do. Once a fix is public, so is the map to everyone who skipped it.",
	"cloudflare": "Anything on the internet gets scanned all day, every day. Cloudflare takes those hits so this system doesn't have to.",
}
TYPES |= network_gates.TYPES
WHY |= network_gates.WHY
WHYTEXT = option("why", "Why it matters: shown when it fails and when the mouse rests on the gate", "text", "")
HELP = option("help", "How to fix it, in your own words: one step per line, web addresses become links. Start a line with Windows:, Linux:, Debian:, Red Hat:, Amazon:, SUSE:, or the maker of a network device such as Cisco: to show it only there", "lines", [])
# network is only for questions: the other kinds are either for computers or for network devices
PLATFORMS = ("both", "windows", "linux", "network")
ROLES = ("both", "workstation", "server")


# ------------------------------------------------------------ settings file
def cleanText(value, where):
	if not isinstance(value, str) or len(value) > MAX_TEXT:
		raise SettingsError("%s has to be text of at most %d characters." % (where, MAX_TEXT))
	return "".join(c for c in value if c.isprintable()).strip()


def cleanOption(spec, value, where):
	kind = spec["kind"]
	where = "%s: %s" % (where, spec["label"])
	if kind == "severity":
		if value not in RANK:
			raise SettingsError("%s has to be red, warning or note." % where)
		return value
	if kind == "choice":
		if value not in spec["choices"]:
			raise SettingsError("%s has to be one of: %s." % (where, ", ".join(spec["choices"])))
		return value
	if kind == "yesno":
		if not isinstance(value, bool):
			raise SettingsError("%s has to be true or false." % where)
		return value
	if kind == "number":
		if isinstance(value, bool) or not isinstance(value, (int, float)) or not spec["low"] <= value <= spec["high"]:
			raise SettingsError("%s has to be a number from %d to %d." % (where, spec["low"], spec["high"]))
		return value
	if kind == "lines":
		if not isinstance(value, list) or len(value) > MAX_LINES:
			raise SettingsError("%s has to be a list of at most %d lines." % (where, MAX_LINES))
		return [line for line in (cleanText(item, where) for item in value) if line]
	text = cleanText(value, where)
	if spec.get("required") and not text:
		raise SettingsError("%s can't be empty." % where)
	return text


def cleanGate(raw):
	if not isinstance(raw, dict):
		raise SettingsError("Every gate has to be an object.")
	name = cleanText(raw.get("name", ""), "A gate name")
	if not name:
		raise SettingsError("Every gate needs a name.")
	ident = raw.get("id")
	if not isinstance(ident, str) or not re.fullmatch(r"[a-z0-9-]{1,60}", ident):
		raise SettingsError("%s: the id may only have a-z, 0-9 and dashes." % name)
	if raw.get("type") not in TYPES:
		raise SettingsError("%s: \"%s\" isn't a known kind of gate." % (name, str(raw.get("type"))[:40]))
	if raw.get("severity") not in (RED, WARNING):
		raise SettingsError("%s: severity has to be red or warning." % name)
	if not isinstance(raw.get("enabled", True), bool):
		raise SettingsError("%s: enabled has to be true or false." % name)
	if raw.get("platform", "both") not in PLATFORMS:
		raise SettingsError("%s: platform has to be both, windows, linux or network." % name)
	if raw.get("platform") == "network" and raw["type"] != "question":
		raise SettingsError("%s: only a question can have network as its platform." % name)
	if raw.get("role", "both") not in ROLES:
		raise SettingsError("%s: role has to be both, workstation or server." % name)
	given = raw.get("options", {})
	specs = TYPES[raw["type"]]["options"]
	if not isinstance(given, dict) or set(given) - {spec["key"] for spec in specs}:
		raise SettingsError("%s has settings this kind of gate doesn't know." % name)
	options = {spec["key"]: cleanOption(spec, given.get(spec["key"], copy.copy(spec["default"])), name) for spec in specs}
	return {
		"id": ident, "name": name, "type": raw["type"], "enabled": raw.get("enabled", True), "severity": raw["severity"],
		"platform": raw.get("platform", "both"), "role": raw.get("role", "both"), "why": cleanOption(WHYTEXT, raw.get("why", ""), name), "help": cleanOption(HELP, raw.get("help", []), name), "options": options,
	}


def cleanSettings(raw):
	if not isinstance(raw, dict) or raw.get("version") != SETTINGS_VERSION or not isinstance(raw.get("gates"), list):
		raise SettingsError("This isn't a gate settings file for this version of the tool.")
	if len(raw["gates"]) > MAX_GATES:
		raise SettingsError("There can be at most %d gates." % MAX_GATES)
	gates = [cleanGate(gate) for gate in raw["gates"]]
	idents = [gate["id"] for gate in gates]
	if len(set(idents)) != len(idents):
		raise SettingsError("Two gates have the same id.")
	return {"version": SETTINGS_VERSION, "gates": gates}


def userFolder():
	return Path(os.environ.get("APPDATA") or Path.home() / ".config") / "SystemReadiness"


def settingsPath():
	"""gates.json beside the tool wins, so one edited copy can be handed to every machine."""
	beside = HOME / "gates.json"
	return userFolder() / "gates.json" if not beside.is_file() and (userFolder() / "gates.json").is_file() else beside


def defaults():
	return cleanSettings(json.loads((TOOLS / "gates.default.json").read_text(encoding="utf-8")))


def load(path=None):
	"""(settings, path). Broken settings raise SettingsError: falling back quietly could drop a gate someone added."""
	path = Path(path) if path else settingsPath()
	if not path.is_file():
		return defaults(), path
	try:
		if path.stat().st_size > MAX_SETTINGS:
			raise SettingsError("%s is too large to be a settings file." % path.name)
		return cleanSettings(json.loads(path.read_text(encoding="utf-8-sig"))), path
	except (OSError, ValueError) as error:
		raise SettingsError("%s can't be read: %s" % (path, error)) from error


def save(settings, path):
	"""Write the settings and return where they went. The version before stays beside it as gates.json.bak."""
	text = json.dumps(cleanSettings(settings), indent="\t", ensure_ascii=False) + "\n"
	places = [Path(path)]
	if places[0] == HOME / "gates.json" and not places[0].is_file():
		places.append(userFolder() / "gates.json")
	for number, place in enumerate(places, 1):
		try:
			place.parent.mkdir(parents=True, exist_ok=True)
			work = place.with_name(place.name + ".new")
			work.write_text(text, encoding="utf-8", newline="\n")
			if place.is_file():
				shutil.copyfile(place, place.with_name(place.name + ".bak"))
			os.replace(work, place)
			return place
		except OSError as error:
			crash_log.record("The settings couldn't be saved to %s" % place, error)
			if number == len(places):
				raise SettingsError("The settings couldn't be saved to %s. Is the folder read-only?" % place) from error


def newIdent(name, gates):
	base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:50] or "gate"
	taken = {gate["id"] for gate in gates}
	return next(ident for ident in [base] + ["%s-%d" % (base, n) for n in range(2, MAX_GATES + 2)] if ident not in taken)


# settings.ini can switch off downloading, for many systems that share one list
mayDownload = True
# settings.ini can point every system at one shared list
sharedList = None


def feedPath():
	"""The newest usable CVE list: the one beside the tool or the one in the user's folder, unless settings.ini names one."""
	if sharedList:
		return Path(sharedList)
	best = None
	for path in (HOME / "data" / "cve.db", userFolder() / "cve.db"):
		try:
			found = cve_feed.info(path)["date"]
			if best is None or found > best[0]:
				best = (found, path)
		except cve_feed.FeedError:
			continue
	return best[1] if best else HOME / "data" / "cve.db"


def feedTarget():
	"""Where an updated list goes: beside the tool when that folder can be written to."""
	if sharedList:
		return Path(sharedList)
	folder = HOME / "data"
	try:
		folder.mkdir(exist_ok=True)
		probe = folder / (".write-test-%s" % cve_feed.unique())
		probe.write_text("", encoding="ascii")
		probe.unlink()
		return folder / "cve.db"
	except OSError:
		return userFolder() / "cve.db"


def refreshFeed(settings, system, say):
	"""Bring the CVE list up to date before a run. When that fails the run goes on: the CVE gate judges the age of the list it has."""
	wanted = [g for g in settings["gates"] if g["type"] in ("cve_scan", "net_cves") and g["enabled"] and g["options"]["autoUpdate"] and applies(g, system)]
	if not wanted or not (system.windows or system.network) or system.simulated or not mayDownload:
		return ""
	source, target = feedPath(), feedTarget()
	try:
		have = cve_feed.info(source)
		if system.now() - have["date"] < timedelta(days=1) and (have["network"] or not system.network):
			return ""
		if source != target:
			# a quick update needs the newest list as its starting point
			shutil.copyfile(source, target)
	except cve_feed.FeedError:
		say("There's no CVE list yet, so the full one is downloaded")
	except OSError as error:
		crash_log.record("The CVE list couldn't be copied", error)
	try:
		cve_feed.update(target, say, network=system.network)
		return ""
	except (OSError, ValueError, KeyError, sqlite3.Error, cve_feed.FeedError) as error:
		crash_log.record("The CVE list couldn't be updated", error)
		return "The newest CVE list couldn't be downloaded (%s), so the one already here was used." % type(error).__name__


# ------------------------------------------------------------ findings
class Findings(list):
	"""What a gate found. Nothing worse than a note means it passed."""

	def __init__(self, gate, info):
		super().__init__()
		self.gate = gate
		self.help = fixes.forThisSystem(gate["help"], info)
		self.good = ""
		self.headline = ""
		self.skipped = False

	def add(self, severity, text, items=(), fix=((), ())):
		# a gate set to warning can never block the certificate, whatever its finer settings say
		if RANK[severity] > RANK[self.gate["severity"]]:
			severity = self.gate["severity"]
		steps, links, *generic = fix
		if severity != NOTE:
			# the owner's own steps for this gate come first
			own = [line for line in self.help if not line.startswith(("http://", "https://"))]
			# own steps replace the general ones for a missing agent, but add to anything more specific
			steps = own if own and generic else own + list(steps)
			links = [("More help", line) for line in self.help if line.startswith(("http://", "https://"))] + list(links)
		self.append({"severity": severity, "text": text, "items": list(items), "fix": list(steps), "links": fixes.cleanLinks(links)})

	def skip(self, reason):
		"""This gate isn't about this system. The report says why."""
		self.skipped, self.headline = True, reason

	def fail(self, text, items=(), fix=((), ())):
		self.add(self.gate["severity"], text, items, fix)

	def note(self, text, items=()):
		self.add(NOTE, text, items)


# ------------------------------------------------------------ agents
def serviceState(system, name):
	"""running, stopped, missing or unknown."""
	if not re.fullmatch(r"[\w .@$-]{1,256}", name) or name.startswith("-"):
		return "missing"
	if system.windows:
		code, output = system.run("sc", "query", name)
		if code == 1060:
			return "missing"
		# the labels are translated on some systems, so go by order: the type line comes first, then the state
		numbers = re.findall(r"^\s*[^:\r\n]+:\s*([0-9a-fA-F]+)\s+\S", output, re.MULTILINE)
		if code != 0 or len(numbers) < 2:
			return "unknown"
		return "running" if numbers[1] == "4" else "stopped"
	code, output = system.run("systemctl", "show", "-p", "LoadState", "-p", "ActiveState", name)
	if code == 0 and "LoadState=" in output:
		if "LoadState=not-found" in output:
			return "missing"
		return "running" if "ActiveState=active" in output else "stopped"
	# no systemd: older systems and some containers
	code, output = system.run("service", name, "status")
	return {None: "unknown", 0: "running", 3: "stopped"}.get(code, "missing")


def agentState(system, services, paths):
	"""(state, the service that decided it). Files without a service count as installed but stopped."""
	states = {name: serviceState(system, name) for name in services}
	for wanted in ("running", "stopped", "unknown"):
		for name, state in states.items():
			if state == wanted and (state != "unknown" or any(system.exists(path) for path in paths)):
				return state, name
	if any(system.exists(path) for path in paths):
		return "stopped", None
	return "missing", None


ASADMIN = (["Close the tool and start it again with admin rights (Windows) or with sudo (Linux). Checking another system? Sign in there with an admin account.", fixes.AGAIN], [])
SETTINGS = (["Open Edit gates, choose this gate and fill in what's missing or wrong.", fixes.AGAIN], [])


def installSteps(name):
	return ["Install %s (admin). Get the installer from your software portal or the team that runs it." % name, "Wait a minute for its service to start.", fixes.AGAIN], [], True


def reportAgent(found, state, service, name, stoppedSeverity, missing=None, stopped=None, readAgain=None):
	if state == "running":
		found.good = "Installed and running (service %s)." % service
	elif state == "stopped":
		found.add(stoppedSeverity, "%s is installed, but %s." % (name, "its service %s isn't running" % service if service else "none of its services were found"), fix=stopped)
	elif state == "unknown":
		found.fail("%s is installed, but the state of its service couldn't be read. Try again with admin or root rights." % name, fix=readAgain or ASADMIN)
	else:
		found.fail("%s wasn't found on this system." % name, fix=missing)


def checkAgent(system, info, gate, answers, found):
	o = gate["options"]
	services, paths = (o["windowsServices"], o["windowsPaths"]) if system.windows else (o["linuxServices"], o["linuxPaths"])
	if not services and not paths:
		found.fail("This gate has no service names or paths for this operating system, so it can't be checked.", fix=SETTINGS)
		return
	if not services:
		if any(system.exists(path) for path in paths):
			found.good = "Installed."
		else:
			found.fail("%s wasn't found on this system." % gate["name"], fix=installSteps(gate["name"]))
		return
	state, service = agentState(system, services, paths)
	reportAgent(found, state, service, gate["name"], o["stoppedSeverity"], installSteps(gate["name"]), (fixes.startSteps([service] if service else [], system.windows), []))


FALCONCTL = "/opt/CrowdStrike/falconctl"


def checkCrowdstrike(system, info, gate, answers, found):
	o = gate["options"]
	name = "The CrowdStrike sensor"
	if system.windows:
		# the driver does the protecting, the service talks to the cloud: both have to run
		states = {s: serviceState(system, s) for s in ("csagent", "CSFalconService")}
		folder = system.exists(r"%ProgramFiles%\CrowdStrike") or system.exists(r"%SystemRoot%\System32\drivers\CrowdStrike")
		if set(states.values()) == {"running"}:
			found.good = "Loaded: the driver and the service are both running."
		elif set(states.values()) == {"missing"} and not folder:
			reportAgent(found, "missing", None, name, o["stoppedSeverity"], fixes.crowdstrikeSteps("missing", True))
		elif "unknown" in states.values():
			found.fail("The state of the CrowdStrike sensor couldn't be read. Try again with admin rights.", fix=ASADMIN)
		else:
			found.add(o["stoppedSeverity"], "%s is installed, but not running: %s." % (name, some("%s is %s" % item for item in states.items() if item[1] != "running")), fix=fixes.crowdstrikeSteps("stopped", True))
		return
	state, service = agentState(system, ["falcon-sensor"], [FALCONCTL])
	missing = fixes.crowdstrikeSteps("missing", False, packager(system), info) if state == "missing" else None
	reportAgent(found, state, service, name, o["stoppedSeverity"], missing, fixes.crowdstrikeSteps("stopped", False))
	if state != "running":
		return
	if not system.isAdmin():
		found.note("Reduced functionality mode and the agent ID weren't checked: that needs root.")
		return
	code, output = system.run(FALCONCTL, "-g", "--rfm-state")
	mode = re.search(r"rfm-state\s*=\s*(true|false)", output, re.IGNORECASE)
	if mode and mode.group(1).lower() == "true":
		found.add(o["healthSeverity"], "The sensor runs in reduced functionality mode, so it isn't protecting this system. The kernel is probably newer than the sensor supports.", fix=fixes.reducedSteps())
	elif not mode:
		found.note("The sensor didn't say whether it's in reduced functionality mode.")
	code, output = system.run(FALCONCTL, "-g", "--aid")
	ident = re.search(r"aid\s*=\s*\"?([0-9a-f]{32})", output, re.IGNORECASE)
	if not ident or not ident.group(1).strip("0"):
		found.add(o["healthSeverity"], "The sensor has no agent ID, so it has never reached the CrowdStrike cloud.", fix=fixes.noAgentIdSteps())


# ------------------------------------------------------------ system updates
WINDOWS_UPDATE = """<# windowsupdate #>
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$search = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
$result = $search.Search("IsInstalled=0 and Type='Software'")
if ($result.ResultCode -ne 2) { throw "The update search ended with code $($result.ResultCode)." }
$security = '0fa1201d-4330-4fa8-8ae9-b877473b6441', 'e6cf1350-c01b-414d-a61f-263d14d133b4'
$list = @(foreach ($u in $result.Updates) {
	[pscustomobject]@{
		title = $u.Title
		security = [bool]($u.MsrcSeverity -or $u.CveIDs.Count -or @($u.Categories | Where-Object { $security -contains $_.CategoryID }).Count)
		hidden = [bool]$u.IsHidden
		optional = [bool]$u.BrowseOnly
	}
})
ConvertTo-Json -Compress -InputObject @{ updates = $list }
"""


def reportUpdates(found, security, other, o, steps):
	"""`steps` gives the fix for a list of updates."""
	if security:
		found.fail("%s waiting." % plural(len(security), "security update"), security, steps(security))
	if other:
		found.add(o["otherSeverity"], "%s waiting that %s for security." % (plural(len(other), "update"), "isn't" if len(other) == 1 else "aren't"), other, steps(other))


def windowsUpdates(system, info, found, o):
	code, output = system.run("powershell", "-NoProfile", "-NonInteractive", "-Command", WINDOWS_UPDATE, timeout=900)
	try:
		updates = json.loads(output[output.index("{"):])["updates"] if code == 0 else None
	except (ValueError, KeyError, TypeError) as error:
		crash_log.record("The Windows Update answer couldn't be read", error)
		updates = None
	if updates is None:
		crash_log.record("Windows Update search failed (%s): %s" % (code, output[:2000]))
		found.fail("Windows Update couldn't be searched, so missing updates are unknown. Check the connection to the update server.", [output.strip()[:300]] if output.strip() else [], fixes.searchFailed())
	else:
		label = lambda u: u["title"] + (" (hidden on this system)" if u["hidden"] else "")
		security = [label(u) for u in updates if u["security"]]
		reportUpdates(found, security, [label(u) for u in updates if not u["security"] and not u["optional"]], o, fixes.windowsUpdateSteps)
		found.note("Optional and driver updates aren't counted.")
	keys = (r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")
	return any(system.registry(key) for key in keys)


def aptPending(system, found):
	"""[(package, suites, new version, old version)], or None when the answer can't be trusted."""
	code, output = system.run("apt", "list", "--upgradable", timeout=180)
	if code != 0:
		found.fail("The package manager couldn't list its updates.", [output.strip()[:300]], fixes.staleSteps("apt"))
		return None
	return re.findall(r"^([^/\s]+)/(\S+) (\S+) \S+ \[upgradable from: ([^\]]+)\]", output, re.MULTILINE)


def isSecurity(suites):
	return "-security" in suites.lower()


def aptSecurity(system, pending):
	"""Names of the packages with a security fix waiting, also when a newer ordinary update hides it."""
	names = {name for name, suites, new, old in pending if isSecurity(suites)}
	rest = {name: old for name, suites, new, old in pending if name not in names}
	if rest:
		code, output = system.run("apt-cache", "madison", *sorted(rest), timeout=180)
		for line in output.splitlines():
			parts = [part.strip() for part in line.split("|")]
			if len(parts) == 3 and parts[0] in rest and parts[0] not in names and isSecurity(parts[2]):
				if system.run("dpkg", "--compare-versions", parts[1], "gt", rest[parts[0]])[0] == 0:
					names.add(parts[0])
	return names


def aptFresh(system, found, days):
	stamp = system.newest("/var/lib/apt/lists/*security*Release")
	if stamp is None:
		found.fail("No downloaded security package list was found. Check that a security repository is set up.", fix=fixes.staleSteps("apt"))
		return False
	age = system.now() - stamp
	if age > timedelta(days=days):
		found.fail("The security package list is %d days old and the limit is %d." % (age.days, days), fix=fixes.staleSteps("apt"))
		return False
	return True


def rpmTool(system):
	return next((tool for tool in ("dnf", "yum") if system.run(tool, "--version")[0] == 0), None)


def rpmExtra(tool, info):
	"""Amazon Linux 2023 and later look only at the release they were built with, so waiting fixes stay invisible without this."""
	return ["--releasever=latest"] if tool == "dnf" and info["id"] == "amzn" else []


def rpmSecurity(system, tool, info, found):
	"""[(advisory, severity, package)], or None. An empty answer only counts when the repositories publish advisories at all."""
	# yum 3 (Amazon Linux 2, RHEL 7) takes these as words, dnf as options
	which = {"yum": ("security", "all")}.get(tool, ("--security", "--all"))
	code, output = system.run(tool, "-q", *rpmExtra(tool, info), "updateinfo", "list", which[0], timeout=600)
	rows = re.findall(r"^\s*(\S+-\S+)\s+(?:security\s+)?(\S+?)(?:/Sec\.)?\s+(\S+\.(?:x86_64|noarch|i686|aarch64|ppc64le|s390x))\b", output, re.MULTILINE)
	if code != 0:
		found.fail("The package manager couldn't list its security advisories. It needs to reach its repositories.", [output.strip()[:300]], fixes.staleSteps(tool))
		return None
	if not rows:
		code, every = system.run(tool, "-q", *rpmExtra(tool, info), "updateinfo", "list", which[1], timeout=600)
		if code != 0 or not re.search(r"\.(?:x86_64|noarch|i686|aarch64|ppc64le|s390x)\b", every):
			found.fail("The repositories on this system don't publish security advisories, so missing fixes are unknown.", fix=(["Turn on the distribution's official repositories, or ask whoever runs your package mirror to include its advisory data (updateinfo).", fixes.AGAIN], []))
			return None
	return rows


def zypperList(system, found, days, command="list-patches"):
	"""[(name, category)] from zypper's XML, or None when the answer can't be trusted."""
	stamp = system.newest("/var/cache/zypp/raw/*/repodata/*")
	if stamp is None or system.now() - stamp > timedelta(days=days):
		found.fail("The package list is %s." % ("missing" if stamp is None else "%d days old and the limit is %d" % ((system.now() - stamp).days, days)), fix=fixes.staleSteps("zypper"))
		return None
	code, output = system.run("zypper", "--non-interactive", "--xmlout", "--no-refresh", command, timeout=600)
	if code != 0 or "<update-list" not in output:
		found.fail("The package manager couldn't list its updates.", [re.sub(r"<[^>]+>", " ", output).strip()[:300]], fixes.staleSteps("zypper"))
		return None
	rows = []
	for tag in re.findall(r"<update\s[^>]*>", output):
		values = dict(re.findall(r"([\w-]+)=\"([^\"]*)\"", tag))
		rows.append((values.get("name", ""), values.get("category", "")))
	return rows


def packager(system):
	if system.run("apt", "--version")[0] == 0 and system.exists("/var/lib/dpkg/status"):
		return "apt"
	if system.run("zypper", "--version")[0] == 0:
		return "zypper"
	return rpmTool(system)


NO_PACKAGER = "This system has no package manager the tool knows (apt, dnf, yum or zypper), so missing updates are unknown."


NO_PACKAGER_STEPS = ["Check this system for updates by hand, the way its maker describes.", "Then replace this gate with a question under Edit gates, so somebody confirms it."]


def updateSteps(tool, info):
	return lambda rows: fixes.linuxUpdateSteps(tool, info, [row.split(" ")[0] for row in rows])


def linuxUpdates(system, info, found, o):
	"""Everything waiting, and whether a restart is needed: True, False or None when nothing on the system can tell."""
	tool = packager(system)
	if tool is None:
		found.fail(NO_PACKAGER, fix=(NO_PACKAGER_STEPS, []))
		return None
	if tool == "apt":
		if aptFresh(system, found, o["maxAgeDays"]):
			pending = aptPending(system, found)
			if pending is not None:
				security = aptSecurity(system, pending)
				label = lambda row: "%s %s (now %s)" % (row[0], row[2], row[3])
				reportUpdates(found, [label(r) for r in pending if r[0] in security], [label(r) for r in pending if r[0] not in security], o, updateSteps(tool, info))
		return system.exists("/var/run/reboot-required")
	if tool == "zypper":
		patches = zypperList(system, found, o["maxAgeDays"])
		if patches is not None:
			security = [name for name, category in patches if category == "security"]
			other = [name for name, category in patches if category != "security"]
			if not patches:
				# packages from outside the distribution come without a patch entry
				other = [name for name, _ in zypperList(system, found, o["maxAgeDays"], "list-updates") or []]
			reportUpdates(found, security, other, o, updateSteps(tool, info))
		code, output = system.run("zypper", "needs-rebooting")
		return {0: False, 102: True}.get(code)
	advisories = rpmSecurity(system, tool, info, found)
	code, output = system.run(tool, "-q", *rpmExtra(tool, info), "check-update", timeout=600)
	if code not in (0, 100):
		found.fail("The package manager couldn't list its updates.", [output.strip()[:300]], fixes.staleSteps(tool))
	else:
		waiting = re.findall(r"^(\S+)\.(?:x86_64|noarch|i686|aarch64|ppc64le|s390x)\s+(\S+)\s+\S+\s*$", output.split("Obsoleting")[0], re.MULTILINE)
		fixedPackages = sorted({row[2] for row in advisories or []})
		fixed = {name.rsplit("-", 2)[0] for name in fixedPackages}
		other = ["%s %s" % row for row in waiting if row[0] not in fixed]
		reportUpdates(found, fixedPackages, other, o, lambda rows: fixes.linuxUpdateSteps(tool, info, (), [row[0] for row in advisories or [] if row[2] in rows]))
	code, output = system.run("needs-restarting", "-r") if tool == "yum" else system.run(tool, "needs-restarting", "-r")
	if "reboot is required" in output.lower() and code == 1:
		return True
	return False if code == 0 else None


def supportEnd(system, info, extended):
	"""(date, None) or (None, why it isn't known)."""
	table = json.loads((TOOLS / "support_dates.json").read_text(encoding="utf-8"))
	if system.windows:
		edition = info["edition"].lower()
		if info["server"]:
			kinds = ["server-sac"] if "acor" in edition or "azurecore" in edition or "sac" in edition else ["server"]
		elif edition.startswith("iotenterprises"):
			kinds = ["iot-ltsc"]
		elif edition.startswith("enterprises"):
			kinds = ["ltsc"]
		elif edition.startswith(("enterprise", "education", "iotenterprise")):
			kinds = ["enterprise", "all"]
		else:
			kinds = ["home-pro", "all"]
		build = info["version"].rpartition(".")[0]
		rows = [row[2:] for row in table["windows"] if row[0] == build and row[1] in kinds]
		if info["server"] and not rows:
			rows = [row[2:] for row in table["windows"] if row[0] == build and row[1].startswith("server")]
	else:
		cycles = table["linux"].get(info["id"], {})
		rows = [cycles[v] for v in (info["version"], info["version"].split(".")[0]) if v in cycles][:1]
	if not rows:
		return None
	end = max(row[1] if extended and row[1] else row[0] for row in rows)
	return date.fromisoformat(end)


def checkUpdates(system, info, gate, answers, found):
	o = gate["options"]
	restart = (windowsUpdates if system.windows else linuxUpdates)(system, info, found, o)
	if restart:
		found.add(o["restartSeverity"], "Updates are installed, but a restart is needed before they take effect.", fix=fixes.restartSteps())
	elif restart is None:
		found.note("Whether a restart is needed couldn't be told.")
	end = supportEnd(system, info, o["extendedSupport"])
	if end is None:
		found.add(WARNING, "The support end date of %s isn't known to this tool. Check it by hand." % info["name"], fix=(["Look up the end of support date for %s and make sure it still gets security fixes." % info["name"]], [("Support end dates", "https://endoflife.date/")]))
	elif end < system.now().date():
		found.add(o["supportSeverity"], "%s went out of support on %s, so new fixes no longer arrive%s." % (info["name"], end.isoformat(), "" if o["extendedSupport"] else " without paid extended support"), fix=fixes.supportSteps(info["name"], system.windows))
	found.good = "Up to date, no restart waiting%s." % (", supported until %s" % end.isoformat() if end else "")


# ------------------------------------------------------------ CVEs
def windowsCves(system, info, found, o, path):
	limit = o["maxAgeDays"]
	try:
		feed = cve_feed.info(path)
	except cve_feed.FeedError as error:
		found.fail(str(error), fix=fixes.FEED_STEPS)
		return
	age = system.now() - feed["date"]
	if age > timedelta(days=limit):
		found.fail("The CVE list is %d days old and the limit is %d, so newer CVEs would be missed." % (age.days, limit), fix=fixes.FEED_STEPS)
	result = software.scan(path, system.programs(), info)
	accepted = software.acceptedCves(o["accepted"])
	bad, unfixed, openCves, old, used, counted = [], [], [], 0, set(), set()
	recent = system.now().year - RECENT_YEARS
	for hit in result["hits"]:
		used |= set(accepted) & (set(hit["sure"]) | set(hit["unsure"]))
		sure = [cve for cve in hit["sure"].values() if cve["id"] not in accepted and cve["score"] >= o["minScore"]]
		if sure:
			counted |= {cve["id"] for cve in sure}
			fixedIn = sorted((cve["fixed"] for cve in sure if cve["fixed"]), key=software.versionKey)
			after = sorted((cve["after"] for cve in sure if cve["after"] and not cve["fixed"]), key=software.versionKey)
			fixed, last, partly = fixedIn[-1] if fixedIn else "", after[-1] if after else "", ""
			if fixed and last and software.compare(last, fixed) >= 0:
				# one record names a later version as still affected, so the first fixed one isn't enough
				partly = "Version %s already fixes %d of the %d. The rest need something newer than %s." % (fixed, len(fixedIn), len(sure), last)
				fixed = ""
			worst = sorted(sure, key=lambda cve: (cve["exploited"], cve["score"], cve["id"]), reverse=True)
			exploited = sum(cve["exploited"] for cve in sure)
			name = hit["name"] + ("" if hit["version"] in hit["name"] or hit["windows"] else " " + hit["version"])
			text = "%s has %s. The worst scores %.1f of 10%s." % (
				name, plural(len(sure), "known CVE"), max(cve["score"] for cve in sure), " and %d %s known to be used by attackers" % (exploited, "is" if exploited == 1 else "are") if exploited else "")
			steps = fixes.cveSteps(hit["name"], hit["version"], fixed, last, hit["entry"].get("fix", ""), exploited, hit["windows"], partly, hit["newer"])
			bad.append((exploited, max(cve["score"] for cve in sure), text, ["%s, score %.1f%s" % (cve["id"], cve["score"], ", exploited" if cve["exploited"] else "") for cve in worst], (steps, fixes.cveLinks(worst, hit["entry"].get("page", "") if not hit["windows"] else "https://learn.microsoft.com/windows/release-health/"))))
		fresh = [cve["id"] for cve in hit["unsure"].values() if cve["id"] not in accepted and cve["score"] >= o["minScore"]]
		new = [name for name in fresh if int(name.split("-")[1]) >= recent]
		old += len(fresh) - len(new)
		if new:
			unfixed.append("%s: %s" % (hit["name"], some(sorted(new, reverse=True), 4)))
			openCves += [hit["unsure"][name] for name in new]
	for *_, text, names, fix in sorted(bad, key=lambda row: row[:2], reverse=True):
		found.fail(text, names, fix)
	if unfixed:
		found.add(o["openSeverity"], "Recent CVEs with no fixed version named, or disputed, for %s." % plural(len(unfixed), "program"), unfixed, ([
			"Read each CVE page below: it says whether your version is affected and what the vendor advises.",
			"If it doesn't apply, or the risk is accepted, add the CVE number and the reason under Edit gates, Known CVEs, Accepted CVEs.",
		], fixes.cveLinks(sorted(openCves, key=lambda cve: cve["score"], reverse=True), "")))
	if used:
		found.add(WARNING, "%s accepted in the settings." % plural(len(used), "CVE"), ["%s: %s" % (name, accepted[name]) for name in sorted(used)], (["Check from time to time whether the reasons still hold. Remove a CVE from the list once it's fixed."], [(name, fixes.NVD + name) for name in sorted(used)[:fixes.MAX_LINKS]]))
	if result["unmatched"]:
		found.add(o["unmatchedSeverity"], "%s not in the CVE list, so not checked against it." % ("%s" % plural(len(result["unmatched"]), "program") + (" is" if len(result["unmatched"]) == 1 else " are")), result["unmatched"], ([
			"Check each program on its vendor's site for a newer version or a security notice.",
			"Uninstall the ones nobody needs.",
			"If a program does have CVEs under another name, add it to tools/software_map.json.",
		], [("Search the CVE database", "https://nvd.nist.gov/vuln/search")]))
	if bad:
		found.headline = "%s in %s." % (plural(len(counted), "known CVE"), plural(len(bad), "program"))
	if result["hidden"]:
		found.note("%s that Windows hides from the installed apps list %s in the CVE list either." % (plural(result["hidden"], "part"), "isn't" if result["hidden"] == 1 else "aren't"))
	if old:
		found.note("%s from before %d %s version, so %s left out." % (plural(old, "CVE record"), recent, "names no usable" if old == 1 else "name no usable", "it was" if old == 1 else "they were"))
	found.good = "%s compared with the CVE list of %s, nothing open." % (plural(result["matched"], "program"), feed["date"].date().isoformat())


def linuxCves(system, info, found, o):
	"""Distributions fix old versions in place, so only their own advisories say which packages are still open."""
	tool = packager(system)
	if tool is None:
		found.fail(NO_PACKAGER, fix=(NO_PACKAGER_STEPS, []))
		return
	rows, packages, idents = None, [], []
	if tool == "apt":
		if aptFresh(system, found, o["maxAgeDays"]):
			pending = aptPending(system, found)
			if pending is not None:
				names = aptSecurity(system, pending)
				rows = ["%s %s (now %s)" % (name, new, old) for name, suites, new, old in pending if name in names]
				packages = sorted(names)
	elif tool == "zypper":
		patches = zypperList(system, found, o["maxAgeDays"])
		rows = None if patches is None else [name for name, category in patches if category == "security"]
		idents = rows or []
	else:
		advisories = rpmSecurity(system, tool, info, found)
		if advisories is not None:
			rows = sorted({"%s (%s, %s)" % (package, advisory, severity) for advisory, severity, package in advisories})
			idents = [row[0] for row in advisories]
	if rows:
		found.fail("%s with a published fix still open." % plural(len(rows), "package"), rows, fixes.linuxUpdateSteps(tool, info, packages, idents))
	found.note("Software installed outside the package manager (snap, flatpak, containers, /opt) isn't covered.")
	found.good = "No package has a published security fix waiting."


def checkCves(system, info, gate, answers, found):
	if system.windows:
		windowsCves(system, info, found, gate["options"], system.cveList() or feedPath())
	else:
		linuxCves(system, info, found, gate["options"])


# ------------------------------------------------------------ Cloudflare
TUNNEL_PORTS = range(20241, 20246)


def cloudflareNetworks():
	return [ipaddress.ip_network(line) for line in json.loads((TOOLS / "cloudflare_ips.json").read_text(encoding="utf-8"))["networks"]]


def cloudflareEvidence(system, host, online):
	"""(proof, problem, unclear): what could be confirmed, what contradicts the answer, what stayed open."""
	proof, problem, unclear = [], [], []
	state, _ = agentState(system, ["cloudflared"], [])
	if state == "running":
		links = [answer.get("readyConnections") for answer in map(system.tunnelReady, TUNNEL_PORTS) if answer]
		links = [n for n in links if isinstance(n, int)]
		if links and max(links) > 0:
			proof.append("The Cloudflare tunnel on this system is connected (%s)." % plural(max(links), "connection"))
		elif links:
			problem.append("The Cloudflare tunnel on this system runs, but has no connection to Cloudflare.")
		else:
			unclear.append("The Cloudflare tunnel service runs, but its status page didn't answer.")
	elif state != "missing":
		problem.append("The Cloudflare tunnel service is installed, but not running.")
	if host and online:
		addresses = [ipaddress.ip_address(text.partition("%")[0]) for text in system.resolve(host)]
		public = [a for a in addresses if a.is_global]
		networks = cloudflareNetworks()
		outside = [str(a) for a in public if not any(a in net for net in networks)]
		if outside:
			problem.append("%s points to %s, which isn't a Cloudflare address, so visitors get past Cloudflare." % (host, some(outside, 3)))
		elif not public:
			unclear.append("%s %s from here." % (host, "only has internal addresses, as seen" if addresses else "couldn't be looked up"))
		else:
			headers = system.webHeaders(host)
			if headers and ("cf-ray" in headers or headers.get("server", "").lower() == "cloudflare"):
				proof.append("%s points to Cloudflare and Cloudflare answered." % host)
			else:
				unclear.append("%s points to Cloudflare, but %s." % (host, "the reply didn't come from Cloudflare" if headers else "it didn't answer from here"))
	elif not proof:
		unclear.append("No public host name was checked online, and no tunnel was confirmed on this system.")
	return proof, problem, unclear


def checkCloudflare(system, info, gate, answers, found):
	facing = answers.get("facing")
	if facing not in ("yes", "no"):
		found.fail("Not answered: is this system internet facing?", fix=fixes.answerSteps())
		return
	if facing == "no":
		address = system.localAddress()
		if address and ipaddress.ip_address(address).is_global:
			found.add(WARNING, "The answer was \"not internet facing\", but this system has the public address %s." % address, fix=(["Check with the network team whether anything can reach this address from the internet.", "If it can, change the answer to yes."], []))
		found.good = "Not internet facing, as answered."
		return
	done = answers.get("done")
	if done != "yes":
		if done == "no":
			found.fail("The system is internet facing and the Cloudflare setup isn't done.", fix=fixes.cloudflareSetup())
		else:
			found.fail("Not answered: is the Cloudflare setup done?", fix=fixes.answerSteps())
		return
	host = str(answers.get("host") or "").strip().rstrip(".").lower()
	if host and not system_access.HOSTNAME.fullmatch(host):
		found.fail("\"%s\" isn't a host name. Use a form like www.example.com." % host[:80], fix=(["Correct the host name in the questions. Leave out https:// and anything after the name.", fixes.AGAIN], []))
		return
	proof, problem, unclear = cloudflareEvidence(system, host, answers.get("online") is True)
	if problem:
		found.fail("The Cloudflare setup was said to be done, but the check disagrees.", problem, fixes.cloudflareWrong())
	elif not proof:
		found.add(gate["options"]["unverifiedSeverity"], "The Cloudflare setup was said to be done, but couldn't be confirmed.", unclear, fixes.cloudflareUnsure())
	elif unclear:
		found.note("Not everything could be confirmed.", unclear)
	found.good = "Internet facing with Cloudflare in place. " + " ".join(proof)


# ------------------------------------------------------------ kinds for added gates
def checkSoftware(system, info, gate, answers, found):
	o = gate["options"]
	name = o["programName"]
	if system.windows:
		versions = [item["version"] for item in system.programs() if item["name"].lower().startswith(name.lower())]
	elif not re.fullmatch(r"[A-Za-z0-9][\w.+:-]*", name):
		found.fail("\"%s\" isn't a package name, so this gate can't be checked." % name, fix=SETTINGS)
		return
	elif packager(system) == "apt":
		code, output = system.run("dpkg-query", "-W", "-f", "${db:Status-Status} ${Version}\\n", name)
		versions = [line.split(" ", 1)[1] for line in output.splitlines() if line.startswith("installed ")] if code == 0 else []
	else:
		code, output = system.run("rpm", "-q", "--qf", "%{VERSION}\\n", name)
		if code is None:
			found.fail("The installed packages couldn't be read.", fix=ASADMIN)
			return
		versions = output.split() if code == 0 else []
	if o["mustBe"] == "absent":
		if versions:
			found.fail("%s is installed (%s) and has to be absent." % (name, some(versions, 3)), fix=(["Uninstall it (admin): Settings, Apps, Installed apps." if system.windows else "Remove the package %s with the package manager (admin)." % name, fixes.AGAIN], []))
		found.good = "%s isn't installed." % name
		return
	if not versions:
		found.fail("%s isn't installed." % name, fix=installSteps(name))
	elif o["minVersion"]:
		# an epoch such as 1: isn't part of the version people write down
		low = [v for v in versions if software.compare(v.rpartition(":")[2], o["minVersion"]) < 0]
		if low:
			found.fail("%s %s is older than %s." % (name, some(low, 3), o["minVersion"]), fix=(["Update %s to %s or later (admin)." % (name, o["minVersion"]), fixes.AGAIN], []))
	found.good = "%s %s is installed." % (name, some(versions, 3))


def checkFile(system, info, gate, answers, found):
	o = gate["options"]
	paths = o["windowsPaths"] if system.windows else o["linuxPaths"]
	if not paths:
		found.fail("This gate has no paths for this operating system, so it can't be checked.", fix=SETTINGS)
		return
	there = [path for path in paths if system.exists(path)]
	if o["mustBe"] == "present":
		if not there:
			found.fail("Not found: %s." % some(paths, 3), fix=(["Install or copy whatever puts this file or folder there (admin).", fixes.AGAIN], []))
		found.good = "Found: %s." % some(there, 3)
	else:
		if there:
			found.fail("Has to be absent, but was found: %s." % some(there, 3), fix=(["Find out what uses it, then remove it (admin).", fixes.AGAIN], []))
		found.good = "Not on this system, as required."


def checkPort(system, info, gate, answers, found):
	o = gate["options"]
	port = int(o["port"])
	isOpen = system.portOpen(port)
	if isOpen != (o["mustBe"] == "open"):
		found.fail("Port %d is %s and has to be %s." % (port, "open" if isOpen else "closed", o["mustBe"]), fix=((
			["Find what listens on it: %s" % ("netstat -abno (admin)" if system.windows else "sudo ss -ltnp"), "Stop or reconfigure that program (admin).", fixes.AGAIN] if isOpen
			else ["Start the program that should listen on port %d (admin)." % port, fixes.AGAIN]), []))
	found.good = "Port %d is %s." % (port, o["mustBe"])


def checkRegistry(system, info, gate, answers, found):
	o = gate["options"]
	if not system.windows:
		found.skipped = True
		return
	value = system.registry(o["key"], o["valueName"])
	if value is None:
		found.fail("%s isn't set." % o["valueName"], fix=(["Set %s under HKEY_LOCAL_MACHINE\\%s to %s, through group policy or with regedit (admin)." % (o["valueName"], o["key"], o["expected"] or "an empty value"), fixes.AGAIN], []))
	elif str(value).lower() != o["expected"].lower():
		found.fail("%s is %s and has to be %s." % (o["valueName"], str(value)[:100], o["expected"]), fix=(["Set %s under HKEY_LOCAL_MACHINE\\%s to %s, through group policy or with regedit (admin)." % (o["valueName"], o["key"], o["expected"] or "an empty value"), fixes.AGAIN], []))
	found.good = "%s is %s." % (o["valueName"], o["expected"])


def checkQuestion(system, info, gate, answers, found):
	o = gate["options"]
	answer = answers.get("answer")
	if answer not in ("yes", "no"):
		found.fail("Not answered: %s" % o["question"], fix=fixes.answerSteps())
	elif answer != o["expected"]:
		found.fail("%s Answer: %s." % (o["question"], answer), fix=(["Do what the question asks about, then answer it with %s." % o["expected"], fixes.AGAIN], []))
	found.good = "%s Answer: %s." % (o["question"], answer)


CHECKS = {
	"agent": checkAgent, "crowdstrike": checkCrowdstrike, "os_updates": checkUpdates, "cve_scan": checkCves, "cloudflare": checkCloudflare,
	"software": checkSoftware, "file": checkFile, "port": checkPort, "registry": checkRegistry, "question": checkQuestion,
	"net_cves": lambda system, info, gate, answers, found: network_gates.checkCves(system, info, gate, answers, found, system.cveList() or feedPath()),
} | network_gates.CHECKS


def questions(gate):
	"""What a gate asks the person. `when` names the answers that have to be given first."""
	if gate["type"] == "cloudflare":
		return [
			dict(key="facing", text="Is this system internet facing?", kind="yesno", when={}, hint="Can anyone on the internet reach it: a website, an API, a VPN, a published port? Then it's yes. Not sure? Ask the network team, don't guess."),
			dict(key="done", text="Is the Cloudflare setup done?", kind="yesno", when={"facing": "yes"}, hint="Is its traffic going through Cloudflare, by a proxied DNS record or a tunnel? If you don't know, it's no."),
			dict(key="host", text="Public host name (optional)", kind="text", when={"facing": "yes", "done": "yes"}, hint="The name people type to reach it, like www.example.com. No https:// in front."),
			dict(key="online", text="Check it online: one DNS lookup and one HTTPS request to that name", kind="check", when={"facing": "yes", "done": "yes"}, hint="Trust, but verify. This proves the name really points at Cloudflare."),
		]
	if gate["type"] == "question":
		return [dict(key="answer", text=gate["options"]["question"], kind="yesno", when={}, hint=gate["why"] or "Answer for this system, as it is right now.")]
	return []


# ------------------------------------------------------------ the run
def about(gate, system):
	"""Whether a gate is about this family at all: computers on one side, network devices and cloud appliances on the other."""
	if gate["type"] in network_gates.TYPES:
		return system.network and bool(system.cloud if gate["type"].startswith("cloud_") else system.device)
	return (gate["platform"] == "network") == system.network


def networkGates(settings):
	"""The standard network gates, when the settings have none at all."""
	if any(gate["type"] in network_gates.TYPES for gate in settings["gates"]):
		return []
	taken = {gate["id"] for gate in settings["gates"]}
	return [dict(gate, id=gate["id"] if gate["id"] not in taken else newIdent(gate["name"], settings["gates"])) for gate in defaults()["gates"] if gate["type"] in network_gates.TYPES]


def forSystem(settings, system):
	"""The gates for this system. Settings saved before the network gates came along get the standard ones: checking nothing would look like passing."""
	return dict(settings, gates=[gate for gate in settings["gates"] + networkGates(settings) if about(gate, system)])


def applies(gate, system):
	if not about(gate, system):
		return False
	if system.network:
		return True
	return gate["platform"] in ("both", "windows" if system.windows else "linux") and gate["role"] in ("both", system_access.role(system))


def runGate(system, info, gate, answers):
	found = Findings(gate, info)
	if not applies(gate, system):
		found.skipped = True
	else:
		try:
			CHECKS[gate["type"]](system, info, gate, answers, found)
		except system_access.ConnectionLost:
			# the rest would only fail for the same reason and say nothing about the system
			raise
		except Exception as error:
			crash_log.record("The gate %s couldn't be checked" % gate["id"], error)
			found.fail("This gate couldn't be checked (%s). The details are in the error log." % type(error).__name__, fix=([
				"Run the checks again, with admin or root rights if you have them.",
				"If it keeps happening, pass on the error log: %s" % (crash_log.state["path"] or "none could be written"),
			], []))
	worst = max((RANK[item["severity"]] for item in found), default=0)
	status = NA if found.skipped else {0: PASS, 1: WARNING, 2: RED}[worst]
	return {
		"id": gate["id"], "name": gate["name"], "severity": gate["severity"], "status": status, "why": gate["why"] or WHY.get(gate["type"], ""), "findings": list(found),
		"summary": (found.headline or ("Not checked on a %s." % info["role"] if gate["role"] not in ("both", info["role"]) else "Doesn't apply to this operating system.")) if status == NA else found.good if status == PASS else found.headline or " ".join(item["text"] for item in found if item["severity"] != NOTE),
	}


def run(settings, system, answers, progress=lambda number, total, gate: None, say=lambda text: None):
	"""Check every enabled gate and return the full result."""
	settings = forSystem(settings, system)
	trouble = refreshFeed(settings, system, say)
	system.connect()
	info = system_access.facts(system)
	active = [gate for gate in settings["gates"] if gate["enabled"]]
	results = []
	for number, gate in enumerate(active, 1):
		progress(number, len(active), gate)
		results.append(runGate(system, info, gate, answers.get(gate["id"], {})))
		if trouble and gate["type"] in ("cve_scan", "net_cves"):
			results[-1]["findings"].append({"severity": NOTE, "text": trouble, "items": [], "fix": [], "links": []})
	checked = [item for item in results if item["status"] != NA]
	return {
		"system": info["hostname"], "os": info["os"], "role": info["role"], "simulated": system.simulated, "via": system.via,
		"time": system.now().astimezone().isoformat(timespec="seconds"),
		"passed": bool(checked) and all(item["status"] != RED for item in checked),
		"gates": results, "off": [gate["name"] for gate in settings["gates"] if not gate["enabled"]],
	}


def warnings(result):
	return [(item["name"], finding) for item in result["gates"] for finding in item["findings"] if finding["severity"] == WARNING]


def explain(gate):
	"""One gate as plain text: what was found, why it matters, the steps and the links."""
	lines = [gate["name"] + ": " + gate["summary"]]
	if gate["why"] and gate["status"] in (RED, WARNING):
		lines += ["", "Why it matters: " + gate["why"]]
	for finding in gate["findings"]:
		lines += ["", {RED: "Blocks", WARNING: "Warning", NOTE: "Note"}[finding["severity"]] + ": " + finding["text"]]
		lines += ["  - " + item for item in finding["items"]]
		if finding["fix"]:
			lines.append("How to fix it:")
			lines += ["  %d. %s" % row for row in enumerate(finding["fix"], 1)]
		lines += ["  %s: %s" % (label, address) for label, address in finding["links"]]
	return "\n".join(lines)
