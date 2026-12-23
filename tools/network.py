#!/usr/bin/env python3
# network: a network device or cloud appliance as a system the gates can check, and the list of devices in devices.ini.
"""NetworkSystem answers topics (see platforms.py) over the API, ssh or SNMP, in the order it is given, and takes the first that can tell.
Passwords for ssh are asked by ssh itself. API keys, API passwords and SNMP passwords come from an environment variable or are asked
once per run. They are kept in memory only: never in a file, a report or the log.
"""

import configparser
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import azure
import crash_log
import device_api
import device_shell
import platforms
import remote
import snmp
from common import CantTell
from remote import ConnectError
from system_access import ConnectionLost, RealSystem

MAX_DEVICES = 2000
MAX_FILE = 2_000_000
KEYS = {
	"host": "", "kind": "auto", "via": "", "user": "", "port": "", "api_port": "443", "snmp_port": "161", "fingerprint": "", "ca": "", "secret_env": "READINESS_SECRET",
	"snmp_version": "", "snmp_user": "", "snmp_auth": "sha256", "snmp_priv": "aes128", "community_env": "READINESS_COMMUNITY", "snmp_auth_env": "READINESS_SNMP_AUTH", "snmp_priv_env": "READINESS_SNMP_PRIV", "azure": "",
}


# ------------------------------------------------------------ one entry
def cleanEntry(name, raw):
	"""An entry with every key, checked. Raises ConnectError with the name in it."""
	def bad(text):
		return ConnectError("%s: %s" % (name, text))

	unknown = set(raw) - set(KEYS)
	if unknown:
		raise bad("there is no setting called %s. Known: %s." % (", ".join(sorted(unknown)), ", ".join(KEYS)))
	entry = dict(KEYS, **{key: str(value).strip() for key, value in raw.items() if str(value).strip()})
	entry["name"] = name
	if entry["kind"] != "auto" and entry["kind"] not in platforms.KINDS:
		raise bad("kind has to be auto or one of: %s." % ", ".join(platforms.KINDS))
	if entry["host"]:
		host, port, user = remote.splitTarget(entry["host"])
		entry["host"], entry["port"], entry["user"] = host, entry["port"] or port or "", remote.checkUser(entry["user"]) or user
	elif not entry["azure"]:
		raise bad("host is missing. Give a host name or an IP address.")
	known = platforms.ways(entry["kind"]) if entry["kind"] != "auto" else ["ssh", "snmp"]
	entry["via"] = [way.strip().lower() for way in entry["via"].split(",") if way.strip()] or known[:1]
	wrong = [way for way in entry["via"] if way not in known]
	if wrong:
		raise bad("%s cannot be reached over %s, only over %s%s." % (platforms.KINDS[entry["kind"]]["label"] if entry["kind"] != "auto" else "A device of kind auto", ", ".join(wrong), " or ".join(known), "" if entry["kind"] != "auto" else ". For the API, say which kind it is"))
	for key in ("port", "api_port", "snmp_port"):
		if entry[key] and not (str(entry[key]).isdigit() and 0 < int(entry[key]) < 65536):
			raise bad("%s has to be a number from 1 to 65535." % key)
	if entry["fingerprint"]:
		entry["fingerprint"] = device_api.plainFingerprint(entry["fingerprint"])
	entry["snmp_version"] = entry["snmp_version"] or ("3" if entry["snmp_user"] else "2c")
	if entry["snmp_version"] not in ("2c", "3") or entry["snmp_auth"] not in snmp.SIGNING or entry["snmp_priv"] not in ("aes128", "none"):
		raise bad("snmp_version is 2c or 3, snmp_auth one of %s, snmp_priv aes128 or none." % ", ".join(snmp.SIGNING))
	if entry["snmp_version"] == "3" and "snmp" in entry["via"] and not entry["snmp_user"]:
		raise bad("SNMP version 3 needs snmp_user.")
	if entry["azure"]:
		entry["azure"] = azure.cleanId(entry["azure"])
	return entry


def loadList(path):
	"""Every device in a devices.ini. Any mistake stops: a device that is quietly left out would look like it passed."""
	path = Path(path)
	try:
		if path.stat().st_size > MAX_FILE:
			raise ConnectError("%s is too large to be a list of devices." % path)
		parser = configparser.ConfigParser(interpolation=None, delimiters=("=",), comment_prefixes=(";", "#"), strict=True, default_section="defaults")
		parser.read_string(path.read_text(encoding="utf-8-sig"), str(path))
	except (OSError, UnicodeDecodeError, configparser.Error) as error:
		raise ConnectError("%s cannot be read: %s" % (path, " ".join(str(error).split()))) from error
	if not parser.sections():
		raise ConnectError("%s has no devices in it." % path)
	if len(parser.sections()) > MAX_DEVICES:
		raise ConnectError("%s has more than %d devices. Split it." % (path, MAX_DEVICES))
	return [cleanEntry(name, dict(parser.items(name))) for name in parser.sections()]


# ------------------------------------------------------------ secrets
class Secrets:
	"""Gets a secret from the environment, or asks once and remembers it for this run. `ask(text)` returns "" when nobody can answer."""

	def __init__(self, ask=lambda text: ""):
		self.ask, self.known = ask, {}

	def get(self, variable, about):
		"""`about` names the device, so what was typed for one is never sent to another."""
		if os.environ.get(variable):
			return os.environ[variable]
		mark = variable, about
		if mark not in self.known:
			self.known[mark] = self.ask(about)
		if not self.known[mark]:
			del self.known[mark]
			raise ConnectError("%s is missing. Set the environment variable %s, or run the tool where it can ask." % (about, variable))
		return self.known[mark]

	def forget(self):
		"""After a refused sign-in, so a typing error can be put right."""
		self.known.clear()


# ------------------------------------------------------------ the system
class NetworkSystem(RealSystem):
	"""What the gates see. `kind` is known after connect(), `cloud` is the Azure side of an appliance or None."""
	windows = False
	network = True

	def __init__(self, entry, secrets, window=False):
		self.entry, self.secrets, self.window = entry, secrets, window
		self.kind = entry["kind"] if entry["kind"] != "auto" else None
		self.lines, self.answers = {}, {}
		self.cloud = None
		self.connect()

	@property
	def via(self):
		names = {"api": "its API", "ssh": "SSH", "snmp": "SNMP"}
		used = [names[way] for way in self.entry["via"]] if self.entry["host"] else []
		return " and ".join((["%s to %s" % (" and ".join(used), self.entry["host"])] if used else []) + (["the Azure API"] if self.entry["azure"] else []))

	def connect(self):
		"""Sign in, or sign in again when the connection was lost. Every run asks the device afresh."""
		self.answers = {}
		if self.entry["azure"]:
			client = azure.signIn(self.secrets)
			if self.cloud:
				# this one was checked before, and somebody may have fixed something since
				client.known.clear()
			self.cloud = azure.Appliance(client, self.entry["azure"])
			if self.kind is None and self.cloud.kind in platforms.KINDS:
				self.kind = self.cloud.kind
		if self.entry["host"]:
			trouble = []
			for way in self.entry["via"]:
				shell = self.lines.get("ssh") if way == "ssh" else None
				if shell and shell["terminal"].alive():
					shell["cli"].known.clear()
					continue
				try:
					self.lines[way] = self.reach(way)
				except ConnectError as error:
					# with several ways in, one is enough to go on. The gates say what it could not tell
					if isinstance(error, device_api.UnknownCertificate) or len(self.entry["via"]) == 1:
						raise
					crash_log.record("%s cannot be reached over %s" % (self.entry["name"], way), error)
					trouble.append(str(error))
					self.lines.pop(way, None)
			if not self.lines:
				raise ConnectError("\n\n".join(trouble))

	def reach(self, way):
		"""Sign in one way. Whatever goes wrong here is a device that cannot be reached, so the next one in a list still gets its turn."""
		try:
			return getattr(self, "open" + way.capitalize())()
		except (CantTell, ConnectionLost) as error:
			raise ConnectError(str(error)) from error
		except (KeyError, IndexError, TypeError, ValueError, AttributeError) as error:
			crash_log.record("%s gave an answer to the sign-in that could not be read" % self.entry["name"], error)
			raise ConnectError("%s answered the sign-in in a form this tool does not know. Is it really a %s?" % (self.entry["name"], platforms.KINDS[self.kind]["label"] if self.kind else "network device")) from error

	def openSsh(self):
		host, port, user = self.entry["host"], int(self.entry["port"]) if self.entry["port"] else None, self.entry["user"]
		program = remote.sshProgram()
		if program is None:
			raise ConnectError("This computer has no ssh program. On Windows it is an optional feature called OpenSSH Client.")
		terminal = remote.sshChannel(program, host, port, user, "", [], self.window, device_shell.Terminal)
		return self.dress(terminal)

	def dress(self, terminal):
		"""Find out what is on the other side, then switch off its pages."""
		cli = platforms.Cli(terminal.ask)
		if self.kind is None:
			for command in ("show version", "get system status", "show system info", "show version all", "show system"):
				self.kind = platforms.detect(terminal.ask(command))
				if self.kind:
					break
			else:
				terminal.close()
				raise ConnectError("%s does not say what make it is in a way this tool knows. Choose its kind yourself: %s." % (self.entry["host"], ", ".join(platforms.KINDS)))
		spec = platforms.KINDS[self.kind]
		if "setup" not in spec:
			terminal.close()
			raise ConnectError("%s is reached over its API, not over ssh." % spec["label"])
		for line in spec["setup"]:
			terminal.ask(line)
		if self.kind == "fortinet-fortios" and re.search(r"Virtual domain configuration:\s*(?:multiple|enable|split)", cli("get system status")):
			# with virtual domains the settings of the whole device are one step away
			terminal.type("config global\n")
			terminal.until(terminal.looksReady, 30)
			terminal.newPrompt()
		return {"terminal": terminal, "cli": cli}

	def openApi(self):
		spec, user = platforms.KINDS[self.kind], self.entry["user"]
		about = "The API key" if not user or self.kind in ("cisco-meraki", "fortinet-fortios") else "The API password of %s" % user
		if self.kind in ("f5-bigip", "arista-eos", "cisco-nxos") and not user:
			raise ConnectError("The API of %s needs a user name." % spec["label"])
		secret = self.secrets.get(self.entry["secret_env"], "%s for %s (%s)" % (about, self.entry["name"], spec["label"]))
		name = spec.get("cliApi") or spec["restApi"]
		link = self.entry["host"] if name == "meraki" else device_api.Https(self.entry["host"], int(self.entry["api_port"]), self.entry["fingerprint"], self.entry["ca"])
		ask = getattr(device_api, name)(link, user, secret)
		if "cliApi" in spec:
			ask = platforms.Cli(ask)
		line = {"cli": ask} if "cliApi" in spec else {"rest": ask}
		# one question now, so a wrong password shows up before the checks start
		(spec["cli"] if "cliApi" in spec else spec["api"])["identity"](ask)
		return line

	def openSnmp(self):
		entry = self.entry
		if entry["snmp_version"] == "3":
			login = {"user": entry["snmp_user"], "auth": entry["snmp_auth"], "authPassword": self.secrets.get(entry["snmp_auth_env"], "The SNMPv3 authentication password of %s for %s" % (entry["snmp_user"], entry["name"]))}
			if entry["snmp_priv"] != "none":
				login["privPassword"] = self.secrets.get(entry["snmp_priv_env"], "The SNMPv3 privacy password of %s for %s" % (entry["snmp_user"], entry["name"]))
		else:
			login = {"community": self.secrets.get(entry["community_env"], "The SNMP community for %s" % entry["name"])}
		try:
			client = snmp.Client(entry["host"], int(entry["snmp_port"]), login)
			found = platforms.snmpIdentity(client)
		except snmp.SnmpError as error:
			raise ConnectError(str(error)) from error
		self.kind = self.kind or found["kind"] or "other"
		return {"snmp": client}

	def close(self):
		for line in self.lines.values():
			for part in ("terminal", "snmp"):
				if part in line:
					line[part].close()
		self.lines = {}

	# ---- what the gates ask
	@property
	def device(self):
		"""Whether there is a sign-in to the device itself, not only to the cloud around it."""
		return bool(self.entry["host"])

	def topic(self, name):
		"""The answer to a topic from the first way that can tell. Raises CantTell with every reason when none can."""
		if name not in self.answers:
			reasons = []
			for way in self.entry["via"]:
				line = self.lines.get(way)
				if line is None:
					reasons.append("It could not be reached over %s." % way.upper())
					continue
				spec = platforms.KINDS[self.kind]
				table, ask = (platforms.SNMP, line["snmp"]) if way == "snmp" else (spec["cli"], line["cli"]) if "cli" in line else (spec["api"], line["rest"])
				if name not in table:
					reasons.append("%s cannot tell this. Reach the device over SSH or its API as well." % way.upper())
					continue
				try:
					self.answers[name] = table[name](ask)
					break
				except (CantTell, snmp.SnmpError) as error:
					reasons.append(str(error))
				except (KeyError, IndexError, TypeError, ValueError, AttributeError) as error:
					# the answer had another shape than any we know
					crash_log.record("An answer about %s from %s could not be read" % (name, self.entry["name"]), error)
					reasons.append("The device answered in a form this tool does not know.")
			else:
				self.answers[name] = CantTell(" ".join(dict.fromkeys(reasons)) or "There is no sign-in to the device itself.")
		if isinstance(self.answers[name], CantTell):
			raise self.answers[name]
		return self.answers[name]

	def show(self, command):
		"""The output of a command from a gate. Only commands that look get through."""
		if not device_shell.onlyLooks(command):
			raise CantTell("\"%s\" is not a command that only looks. Use one that starts with show, get or display, without | or >." % command[:80])
		for line in self.lines.values():
			if "cli" in line:
				return line["cli"](command)
		raise CantTell("Commands need SSH, or the API of an Arista, Nexus or Palo Alto device.")

	def snmpValue(self, oid):
		if "snmp" not in self.lines:
			raise CantTell("SNMP is not one of the ways this device is reached.")
		try:
			return snmp.text(self.lines["snmp"]["snmp"].get(oid)[0])
		except snmp.SnmpError as error:
			raise CantTell(str(error)) from error

	def portAnswers(self, port):
		"""Whether a TCP port of the device answers from this computer. None when that says nothing, as for a Meraki serial number."""
		return remote.answers(self.entry["host"], port, 3) if self.device and self.kind != "cisco-meraki" else None

	def hostname(self):
		return self.facts()["hostname"]

	def isAdmin(self):
		return False

	def facts(self):
		found = {"name": "", "version": "", "model": "", "hostname": ""}
		if self.device:
			try:
				found = self.topic("identity")
			except CantTell as error:
				crash_log.record("%s did not say what it is: %s" % (self.entry["name"], error))
				found["name"] = platforms.KINDS[self.kind]["label"]
		elif self.cloud:
			found = dict(found, name=self.cloud.label, hostname=self.cloud.name)
		text = " ".join(part for part in (found["name"], found["version"]) if part)
		detail = [part for part in (found["model"], "in Azure" if self.cloud else "") if part]
		return {
			"family": "network", "role": "network", "id": self.kind or "azure", "name": found["name"], "version": found["version"], "model": found["model"],
			"hostname": found["hostname"] or (self.cloud.name if self.cloud else "") or self.entry["name"], "os": text + (" (%s)" % ", ".join(detail) if detail else ""),
		}


class SimNetwork(NetworkSystem):
	"""A simulated device from a scenario: `commands` are answers on its command line, `rest` answers of its API, `snmp` values by oid, `azure` answers of Azure."""
	simulated = True

	def __init__(self, data):
		self.data = data
		super().__init__(cleanEntry(data["hostname"], data.get("entry", {"host": "192.0.2.10", "kind": data.get("kind", "other"), "via": ""})), Secrets())

	def connect(self):
		self.answers, commands, rest, values = {}, self.data.get("commands", {}), self.data.get("rest", {}), self.data.get("snmp", {})

		def ask(path, body=None):
			if path not in rest:
				raise CantTell("The device does not have this part of the API (HTTP 404).")
			return rest[path]

		def run(command, timeout):
			return commands.get(command, "% Invalid input detected at '^' marker.")

		class Values:
			def get(self, *oids):
				return [item.encode("utf-8") if isinstance(item := values.get(oid), str) else item for oid in oids]

			def walk(self, root):
				return {oid[len(root) + 1:]: self.get(oid)[0] for oid in values if oid.startswith(root + ".")}

			def close(self):
				pass
		if self.entry["azure"]:
			self.cloud = azure.Appliance(azure.Simulated(self.data["azure"]), self.entry["azure"])
		if self.entry["host"]:
			spec = platforms.KINDS[self.kind]
			for way in self.entry["via"]:
				self.lines[way] = {"snmp": Values()} if way == "snmp" else {"cli": platforms.Cli(run)} if way == "ssh" or "cliApi" in spec else {"rest": ask}

	def now(self):
		return datetime.fromisoformat(self.data["now"]) if "now" in self.data else datetime.now(timezone.utc)

	def cveList(self):
		return self.data.get("cveList")

	def portAnswers(self, port):
		return port in self.data.get("openPorts", [])


def open(entry, secrets, window=False):
	system = NetworkSystem.__new__(NetworkSystem)
	try:
		system.__init__(entry, secrets, window)
		return system
	except BaseException:
		# the connections that did work are closed again
		if hasattr(system, "lines"):
			system.close()
		raise
