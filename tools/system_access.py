#!/usr/bin/env python3
# system_access: the only place that touches the computer. Gates ask it questions, and tests swap in a simulated one.
"""RealSystem reads this computer. SimSystem answers from a scenario file, so every gate can be tried anywhere.
Everything here only reads. Nothing is installed, changed or started.
"""

import glob
import json
import os
import platform
import re
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import crash_log
import cve_feed

MAX_OUTPUT = 5_000_000
MAX_READ = 1_000_000
UNINSTALL = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
HOSTNAME = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?", re.IGNORECASE)


def plainEnvironment(**more):
	"""For starting Windows PowerShell. PowerShell 7 hands down its own module path, and Windows PowerShell then loads modules that do not fit it."""
	return dict({key: value for key, value in os.environ.items() if key.upper() != "PSMODULEPATH"}, **more)


class ConnectionLost(Exception):
	"""The system being checked cannot be asked anything any more, so the run has to stop."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
	def redirect_request(self, *args, **kwargs):
		return None


class RealSystem:
	simulated = False
	# how a system elsewhere is reached, empty for this computer
	via = ""
	# a network device or cloud appliance, see network.py. It has its own gates
	network = False
	# workstation or server, see role()
	role = None

	def __init__(self):
		self.windows = os.name == "nt"

	def connect(self):
		"""Nothing to do here, see remote.py."""

	def close(self):
		"""Nothing to do here, see remote.py."""

	def hostname(self):
		return socket.gethostname() or platform.node()

	def now(self):
		return datetime.now(timezone.utc)

	def cveList(self):
		"""A CVE list to use instead of the installed one: only simulated systems bring their own."""
		return None

	def isAdmin(self):
		if self.windows:
			import ctypes
			return bool(ctypes.windll.shell32.IsUserAnAdmin())
		return os.geteuid() == 0

	def run(self, *args, timeout=60):
		"""(exit code, output). The code is None when the program is not there or did not finish."""
		args = list(args)
		options = {}
		if self.windows:
			# full paths, so a program of the same name in another folder is never started
			system32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
			args[0] = str(system32 / {"powershell": r"WindowsPowerShell\v1.0\powershell.exe"}.get(args[0], args[0] + ".exe"))
			options["creationflags"] = subprocess.CREATE_NO_WINDOW
			options["env"] = plainEnvironment()
		else:
			options["env"] = dict(os.environ, LC_ALL="C", LANG="C", PATH="/usr/sbin:/usr/bin:/sbin:/bin")
		try:
			done = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout, **options)
		except FileNotFoundError:
			return None, "not found"
		except subprocess.TimeoutExpired as error:
			crash_log.record("%s took longer than %d seconds" % (args[0], timeout), error)
			return None, "no answer within %d seconds" % timeout
		except OSError as error:
			crash_log.record("%s could not be started" % args[0], error)
			return None, "could not be started (%s)" % type(error).__name__
		return done.returncode, done.stdout[:MAX_OUTPUT].decode("utf-8", "replace")

	def exists(self, path):
		path = os.path.expandvars(path)
		try:
			return bool(glob.glob(path)) if any(c in path for c in "*?[") else os.path.lexists(path)
		except (OSError, ValueError) as error:
			crash_log.record("A path could not be checked", error)
			return False

	def readText(self, path):
		try:
			with open(path, encoding="utf-8", errors="replace") as source:
				return source.read(MAX_READ)
		except OSError:
			return None

	def newest(self, *patterns):
		"""When the newest matching file was changed, or None."""
		times = []
		for pattern in patterns:
			for path in glob.glob(pattern):
				try:
					times.append(os.path.getmtime(path))
				except OSError:
					continue
		return datetime.fromtimestamp(max(times), timezone.utc) if times else None

	def registry(self, key, name=None):
		"""A value under HKEY_LOCAL_MACHINE, or True for a key that exists when no name is given. None when it is not there."""
		if not self.windows:
			return None
		import winreg
		try:
			with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as handle:
				return True if name is None else winreg.QueryValueEx(handle, name)[0]
		except FileNotFoundError:
			return None
		except OSError as error:
			crash_log.record("A registry key could not be read", error)
			return None

	def signedIn(self):
		"""Names of the user parts of the registry that are loaded: everyone who's signed in. A run as the system itself has no programs of its own."""
		import winreg
		names = []
		try:
			while True:
				names.append(winreg.EnumKey(winreg.HKEY_USERS, len(names)))
		except OSError:
			return names

	def programs(self):
		"""Installed Windows programs: a list of dicts with name, version, publisher and hidden."""
		import winreg
		found = {}
		places = (
			(winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY, UNINSTALL),
			(winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY, UNINSTALL),
		) + tuple((winreg.HKEY_USERS, 0, name + "\\" + UNINSTALL) for name in self.signedIn())
		for hive, view, place in places:
			try:
				root = winreg.OpenKey(hive, place, 0, winreg.KEY_READ | view)
			except (FileNotFoundError, PermissionError):
				# another person's own programs can only be read with admin rights
				continue
			with root:
				for index in range(winreg.QueryInfoKey(root)[0]):
					try:
						with winreg.OpenKey(root, winreg.EnumKey(root, index)) as entry:
							values = {}
							for name in ("DisplayName", "DisplayVersion", "Publisher", "SystemComponent", "ParentKeyName"):
								try:
									values[name] = winreg.QueryValueEx(entry, name)[0]
								except FileNotFoundError:
									pass
					except OSError as error:
						crash_log.record("An installed program could not be read", error)
						continue
					if values.get("DisplayName") and not values.get("ParentKeyName"):
						item = {
							"name": str(values["DisplayName"]).strip()[:200],
							"version": str(values.get("DisplayVersion", "")).strip()[:60],
							"publisher": str(values.get("Publisher", "")).strip()[:200],
							"hidden": bool(values.get("SystemComponent")),
						}
						found[(item["name"], item["version"])] = item
		return sorted(found.values(), key=lambda item: item["name"].lower())

	def localAddress(self):
		"""The address this computer uses for outgoing traffic. Opening a UDP socket this way sends nothing."""
		try:
			with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
				probe.connect(("192.0.2.1", 9))
				return probe.getsockname()[0]
		except OSError:
			return None

	def portOpen(self, port):
		try:
			with socket.create_connection(("127.0.0.1", port), timeout=2):
				return True
		except OSError:
			return False

	def tunnelReady(self, port):
		"""The JSON a cloudflared tunnel gives on its local /ready page, or None."""
		opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
		try:
			with opener.open("http://127.0.0.1:%d/ready" % port, timeout=2) as reply:
				answer = json.loads(reply.read(10_000))
		except urllib.error.HTTPError as error:
			try:
				answer = json.loads(error.read(10_000))
			except (OSError, ValueError):
				return None
		except (OSError, ValueError):
			return None
		return answer if isinstance(answer, dict) else None

	def resolve(self, host):
		try:
			return sorted({item[4][0] for item in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)})
		except (OSError, UnicodeError):
			return []

	def webHeaders(self, host):
		"""Reply headers of one HTTPS request to the host, lower-case names. None when it cannot be reached."""
		request = urllib.request.Request("https://%s/" % host, method="HEAD", headers={"User-Agent": "system-readiness-check"})
		opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=cve_feed.tlsContext()))
		try:
			with opener.open(request, timeout=15) as reply:
				return {k.lower(): v for k, v in reply.headers.items()}
		except urllib.error.HTTPError as error:
			# a 403 or a redirect still shows who answered
			return {k.lower(): v for k, v in error.headers.items()}
		except (OSError, ValueError) as error:
			crash_log.record("The public host name could not be reached", error)
			return None


class SimSystem(RealSystem):
	"""Answers from a scenario: a dict, see tests/scenarios. Anything the scenario does not mention is not there."""
	simulated = True

	def __init__(self, scenario):
		self.data = scenario
		self.windows = scenario["platform"] == "windows"

	def hostname(self):
		return self.data["hostname"]

	def now(self):
		text = self.data.get("now")
		return datetime.fromisoformat(text) if text else datetime.now(timezone.utc)

	def cveList(self):
		return self.data.get("cveList")

	def isAdmin(self):
		return self.data.get("admin", True)

	def run(self, *args, timeout=60):
		# the PowerShell scripts are long, so a scenario names them by the word in their first comment
		line = " ".join(args)
		mark = re.search(r"<# (\w+) #>", line)
		found = self.data.get("commands", {}).get(mark.group(1) if mark else line)
		if found is None:
			# sc.exe says 1060 for a service that is not installed
			return (1060, "[SC] OpenService FAILED 1060:") if args[0] == "sc" else (None, "not found")
		output = found[1]
		return found[0], output if isinstance(output, str) else json.dumps(output)

	def exists(self, path):
		return path in self.data.get("paths", []) or path in self.data.get("files", {})

	def readText(self, path):
		return self.data.get("files", {}).get(path)

	def newest(self, *patterns):
		text = next((self.data["times"][p] for p in patterns if p in self.data.get("times", {})), None)
		return datetime.fromisoformat(text) if text else None

	def registry(self, key, name=None):
		values = self.data.get("registry", {}).get(key)
		return values if values is None else True if name is None else values.get(name)

	def programs(self):
		return [dict({"version": "", "publisher": "", "hidden": False}, **item) for item in self.data.get("programs", [])]

	def localAddress(self):
		return self.data.get("address")

	def portOpen(self, port):
		return port in self.data.get("openPorts", [])

	def tunnelReady(self, port):
		return self.data.get("tunnels", {}).get(str(port))

	def resolve(self, host):
		return self.data.get("dns", {}).get(host, [])

	def webHeaders(self, host):
		return self.data.get("web", {}).get(host)


# ------------------------------------------------------------ what this computer is
def windowsFacts(system):
	key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
	get = lambda name: str(system.registry(key, name) or "")
	build = int(get("CurrentBuild") or 0) if get("CurrentBuild").isdigit() else 0
	product = get("ProductName") or "Windows"
	server = get("InstallationType").lower().startswith("server")
	if build >= 22000 and not server:
		# Windows 11 still calls itself Windows 10 in the registry
		product = product.replace("Windows 10", "Windows 11")
	major = get("CurrentMajorVersionNumber") or "10"
	version = "%s.%s.%d.%s" % (major, get("CurrentMinorVersionNumber") or "0", build, get("UBR") or "0")
	text = " ".join(part for part in (product, get("DisplayVersion")) if part)
	return {"family": "windows", "name": text, "version": version, "build": build, "edition": get("EditionID"), "server": server, "release": get("DisplayVersion").lower()}


def linuxFacts(system):
	values = {}
	for line in (system.readText("/etc/os-release") or system.readText("/usr/lib/os-release") or "").splitlines():
		key, mark, value = line.partition("=")
		if mark:
			values[key.strip()] = value.strip().strip("\"'")
	code, kernel = system.run("uname", "-r")
	return {
		"family": "linux", "name": values.get("PRETTY_NAME") or values.get("NAME") or "Linux", "id": values.get("ID", "linux"),
		"like": values.get("ID_LIKE", "").split(), "version": values.get("VERSION_ID", ""), "kernel": kernel.strip() if code == 0 else "",
	}


# what Linux distributions call their editions in os-release
WORKSTATION_EDITIONS = {"workstation", "client", "desktop", "kde", "silverblue", "kinoite"}
# chassis types from the SMBIOS standard: laptops, tablets and the like, then desk and tower computers
PORTABLE, DESK = {"8", "9", "10", "11", "14", "30", "31", "32"}, {"3", "4", "5", "6", "7", "13", "15", "16"}


def findRole(system):
	if system.windows:
		return "workstation" if str(system.registry(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "InstallationType") or "").lower() == "client" else "server"
	found = re.search(r"^VARIANT_ID=[\"']?([\w.-]+)", system.readText("/etc/os-release") or system.readText("/usr/lib/os-release") or "", re.MULTILINE)
	if found:
		return "workstation" if found.group(1).lower() in WORKSTATION_EDITIONS else "server"
	chassis = (system.readText("/sys/class/dmi/id/chassis_type") or "").strip()
	if chassis in PORTABLE:
		return "workstation"
	# a tower can be either, so it also has to start with a desktop
	return "workstation" if chassis in DESK and system.run("systemctl", "get-default")[1].strip() == "graphical.target" else "server"


def role(system):
	"""workstation or server. Anything unclear is a server, because servers get more checks."""
	if system.role is None:
		system.role = findRole(system)
	return system.role


def facts(system):
	if system.network:
		return system.facts()
	result = windowsFacts(system) if system.windows else linuxFacts(system)
	result["hostname"] = system.hostname()
	detail = "build " + result["version"] if system.windows else "kernel " + result["kernel"] if result["kernel"] else ""
	result["role"] = role(system)
	result["os"] = ("%s (%s)" % (result["name"], detail) if detail else result["name"]) + ", " + result["role"]
	return result
