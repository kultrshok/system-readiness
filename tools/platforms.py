#!/usr/bin/env python3
# platforms: what the tool knows about each make of network device: what to ask, and how to read the answer.
"""Every platform answers the same topics, so the gates do not have to know what they are talking to:

identity  {"name", "version", "model", "hostname", "serial"}
clock     (True when synchronized, a few words about it)
logging   [log servers]
access    {"telnet": bool, "http": bool, "snmp": [community names], None for the ones the device does not say}
signin    [central sign-in methods, such as tacacs+]
saved     True, False, or None for devices that save every change by themselves
health    {"problems": [text], "seen": how many states were read, "cpu": percent or None, "memory": percent or None}
peer      {"configured": bool, "ok": bool, "text": str}
ports     {name: True when up}

A reader raises CantTell when it does not recognize the answer. It never guesses: an empty answer is not a good answer.
Commands only look. The setup lines change this one session (no pages), never the device.
"""

import json
import re
import xml.etree.ElementTree as ElementTree

from common import CantTell

REFUSED = re.compile(r"^\s*(?:\^\s*)?(?:%\s*(?:invalid|incomplete|ambiguous|unrecognized|unknown|permission|authorization|bad|cannot|command)|invalid (?:input|command|syntax)|unknown command|syntax error|command (?:fail|parse error|authorization failed)|error: |error:\s*%|unknown action|permission denied|authorization (?:failed|denied)|you do not have|insufficient privilege|cli error|clinfr\d+|nmsclierror|server error)", re.IGNORECASE | re.MULTILINE)
WRONG = re.compile(r"\b(?:fail(?:ed|ure|ing)?|fault(?:y|ed)?|critical|bad|not ok|notok|shutdown|shut|down|alarm|absent-input|no input|over ?temp\w*)\b", re.IGNORECASE)
RIGHT = re.compile(r"\b(?:ok|okay|good|normal|green|powered-up|active|operational|online|up)\b", re.IGNORECASE)
HARMLESS = re.compile(r"threshold|thresh\b|number of \w+ alarms?:?\s*0\b|no alarms|alarms?\s*:\s*(?:none|0|no|false)\b|fail(?:ure)?s?\s*[:=]\s*0\b|critical\s+(?:warning|high|low|limit|max)|status\s+codes?", re.IGNORECASE)
# how a configuration starts on the makes that also mark its end
WHOLE = ((r"^Current configuration : \d+ bytes|^!! IOS XR Configuration|^! Command: show running-config$", r"^end\s*$"), (r"^ASA Version ", r"^Cryptochecksum:\s*\S+"))
DEFAULT_COMMUNITIES = {"public", "private", "cisco", "snmp", "community", "admin", "manager"}


class Cli:
	"""The command line of a device, over ssh or through its API. Each answer is asked for once."""

	def __init__(self, run):
		self.run, self.known = run, {}

	def __call__(self, command, timeout=90):
		if command not in self.known:
			self.known[command] = self.run(command, timeout)
		text = self.known[command]
		if REFUSED.search("\n".join(text.strip().split("\n")[:6])):
			raise CantTell("The device did not accept \"%s\". The account may not be allowed to, or this model does not have it." % command)
		return text

	def first(self, *commands):
		"""The first of these the device accepts: models of one make do not all know the same words."""
		for command in commands[:-1]:
			try:
				return self(command)
			except CantTell:
				continue
		return self(commands[-1])

	def config(self, command="show running-config", need=r"(?m)^(?:hostname|switchname|interface|vlan)\b"):
		text = self(command, 180)
		if len(text.strip().split("\n")) < 5 or not re.search(need, text):
			raise CantTell("The device did not show its configuration. The account may only see part of it.")
		# a missing line about telnet only means something when the whole configuration is here
		for start, end in WHOLE:
			if re.search(start, text, re.MULTILINE) and not re.search(end, text, re.MULTILINE):
				raise CantTell("The device only showed the first part of its configuration.")
		return text


def find(pattern, text, otherwise=""):
	found = re.search(pattern, text, re.MULTILINE | re.IGNORECASE)
	return found.group(1).strip() if found else otherwise


def every(pattern, text):
	return list(dict.fromkeys(re.findall(pattern, text, re.MULTILINE | re.IGNORECASE)))


def has(pattern, text):
	return re.search(pattern, text, re.MULTILINE | re.IGNORECASE) is not None


def need(found, what):
	if not found:
		raise CantTell("The device answered, but %s could not be read from it." % what)
	return found


def identity(name, version, model="", hostname="", serial=""):
	return {"name": name, "version": need(version, "the software version"), "model": model, "hostname": hostname, "serial": serial}


def percent(text):
	return None if text in ("", None) else float(text)


def states(text, cpu=None, memory=None):
	"""Read tables of power supplies, fans and sensors: every make has its own columns, but they all say OK or say what is wrong."""
	problems, seen = [], 0
	for line in text.split("\n"):
		if HARMLESS.search(line) or not line.strip():
			continue
		wrong = WRONG.search(line)
		if wrong and not re.search(r":\s*$", line):
			problems.append(" ".join(line.split())[:160])
		seen += bool(wrong or RIGHT.search(line))
	return {"problems": problems, "seen": seen, "cpu": percent(cpu), "memory": percent(memory)}


def same(running, startup):
	"""Compare two configurations without the lines that always differ: comments, times, sizes and certificates."""
	def plain(text):
		kept, certificate = [], False
		for line in text.split("\n"):
			line = line.rstrip()
			if re.match(r"\s+certificate ", line):
				certificate = True
			elif certificate:
				certificate = not re.match(r"\s+quit\b|\S", line)
			elif line.strip() and not re.match(r"[!:;#]|Building configuration|Current configuration|Startup configuration|Using \d+|ntp clock-period|Cryptochecksum", line):
				kept.append(line)
		return kept
	return plain(running) == plain(startup)


def interfaceTable(text):
	"""{name: up} from tables with name, state and line protocol."""
	rows = re.findall(r"^\s*(\S+)\s+(?:(?:[\d.]+(?:/\d+)?|unassigned|--)\s+)?(?:YES\s+\S+\s+)?(up|down|deleted|reset|admin(?:istratively)?[ -]down)\s+(up|down|admin-down|lowerlayerdown|notpresent|unknown)\b", text, re.MULTILINE | re.IGNORECASE)
	return need({name: state.lower() == "up" and line.lower() == "up" for name, state, line in rows}, "the list of interfaces")


# ------------------------------------------------------------ Cisco IOS and IOS XE
def iosIdentity(cli):
	text = cli("show version")
	xe = "IOS-XE" in text or "IOS XE" in text
	version = find(r"^Cisco IOS.XE Software, Version (\S+)", text) if xe else ""
	version = version or find(r"^Cisco .*Software.*, Version ([^\s,]+)", text)
	# 17.09.04a and 17.9.4a are the same release
	version = ".".join(part.lstrip("0") or "0" for part in version.split(".")) if xe else version
	return identity("Cisco IOS XE" if xe else "Cisco IOS", version, find(r"^Model Number\s*:\s*(\S+)", text) or find(r"^cisco (\S+) \(", text), find(r"^(\S+) uptime is", text), find(r"^Processor board ID (\S+)", text))


def ntpStatus(cli):
	text = cli("show ntp status")
	if has(r"clock is synchronized", text):
		return True, "stratum %s, from %s" % (find(r"stratum (\d+)", text, "unknown"), find(r"reference is (\S+)", text, "unknown").rstrip(","))
	if has(r"clock is unsynchronized|NTP is not enabled", text):
		return False, "not synchronized"
	raise CantTell("The device answered, but the state of its clock could not be read from it.")


def iosLogging(cli):
	return every(r"^logging host (?:ipv6 )?(\S+)", cli.config()) + every(r"^logging (\d+\.\d+\.\d+\.\d+)", cli.config())


def iosAccess(cli):
	config = cli.config()
	blocks = re.findall(r"^line vty [^\n]*\n((?:[ \t]+[^\n]*\n?)*)", config + "\n", re.MULTILINE)
	telnet = None
	if blocks:
		ways = [find(r"^\s+transport input (.+)$", block) for block in blocks]
		# without that line the answer depends on the release, so it stays open
		telnet = True if any(re.search(r"\b(?:telnet|all)\b", way) for way in ways) else None if "" in ways else False
	if has(r"^ip http server", config):
		http = True
	elif has(r"^no ip http server", config):
		http = False
	else:
		try:
			http = {"enabled": True, "disabled": False}.get(find(r"^HTTP server status:\s+(\w+)", cli("show ip http server status")).lower())
		except CantTell:
			# a model without a web server does not know the command
			http = False
	return {"telnet": telnet, "http": http, "snmp": every(r"^snmp-server community (\S+)", config)}


def iosSignin(cli):
	config = cli.config()
	if not has(r"^aaa new-model", config):
		return []
	names = {name: kind for kind, name in re.findall(r"^aaa group server (\S+) (\S+)", config, re.MULTILINE)}
	return [names.get(group, group) for group in every(r"^aaa authentication login \S+ (?:local )?group (\S+)", config)]


def iosSaved(cli):
	running = cli.config()
	stamp = lambda word: find(r"^! %s at (.*?)(?: by .*)?$" % word, running)
	changed, written = stamp("Last configuration change"), stamp("NVRAM config last updated")
	if changed and written:
		return moment(changed) <= moment(written)
	if has(r"^! No configuration change since last restart", running):
		return True
	return same(running, cli.config("show startup-config"))


def moment(text):
	"""10:15:01 UTC Mon Dec 1 2025 as something that sorts."""
	found = re.search(r"(\d+):(\d+):(\d+).*?\b([A-Z][a-z]{2}) +(\d+) +(\d{4})", text)
	months = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()
	if not found or found.group(4) not in months:
		raise CantTell("The device answered, but the time of its last change could not be read from it.")
	hour, minute, second, month, day, year = found.groups()
	return int(year), months.index(month), int(day), int(hour), int(minute), int(second)


def iosHealth(cli):
	cpu = find(r"five minutes: (\d+)%", cli("show processes cpu | include CPU utilization"))
	return states(cli.first("show environment all", "show env all", "show environment"), cpu)


def iosPeer(cli):
	text = cli.first("show redundancy states", "show redundancy")
	peer = find(r"peer state\s*=\s*\d+\s*-(.+)$", text)
	configured = has(r"^\s*Configured Redundancy Mode\s*=\s*(?!non)|^\s*Redundancy Mode \(Configured\)\s*=\s*(?!non)", text) or "STANDBY HOT" in peer
	if not peer and not has(r"Redundancy Mode|my state", text):
		raise CantTell("The device answered, but the state of its standby could not be read from it.")
	if configured and has(r"^\s*Mode\s*=\s*Simplex", text):
		# a switch on its own looks the same here as one that lost the rest of its stack. The list of the stack tells them apart
		try:
			rows = re.findall(r"^\s*\*?\s*(\d+)\s+(?:Active|Standby|Member|Master)\s+[0-9a-f.]+\s+.*$", cli("show switch"), re.MULTILINE | re.IGNORECASE)
		except CantTell:
			rows = []
		if len(rows) == 1:
			return {"configured": False, "ok": False, "text": "it is not in a stack"}
	return {"configured": configured, "ok": "STANDBY HOT" in peer, "text": "the other one says %s" % (peer.strip().lower() or "nothing")}


IOS = {
	"identity": iosIdentity, "clock": ntpStatus, "logging": iosLogging, "access": iosAccess, "signin": iosSignin, "saved": iosSaved, "health": iosHealth, "peer": iosPeer,
	"ports": lambda cli: interfaceTable(cli("show interfaces description")),
}


# ------------------------------------------------------------ Cisco NX-OS
def nxIdentity(cli):
	text = cli("show version")
	version = find(r"^\s+(?:NXOS|system):\s+version\s+([^\s\[]+)", text)
	return identity("Cisco NX-OS", version, find(r"^\s+cisco\s+Nexus\S*\s+(\S+)", text), find(r"^\s+Device name:\s*(\S+)", text), find(r"Processor Board ID\s+(\S+)", text))


def nxClock(cli):
	text = cli("show ntp peer-status")
	need(has(r"Total peers|remote\s+local", text), "the state of its clock")
	server = find(r"^\s*\*\s*([^\s-]\S+)", text)
	return bool(server), "from %s" % server if server else "no server is selected"


def nxAccess(cli):
	config = cli.config()
	return {"telnet": has(r"^feature telnet\b", config), "http": has(r"^nxapi http port", config), "snmp": every(r"^snmp-server community (\S+)", config)}


def nxHealth(cli):
	use = cli("show system resources")
	idle, total, used = find(r"CPU states\s*:.*?([\d.]+)%\s+idle", use), find(r"Memory usage:\s+(\d+)K total", use), find(r"(\d+)K used", use)
	return states(cli("show environment"), 100 - float(idle) if idle else None, 100 * int(used) / int(total) if total and used and int(total) else None)


def nxPeer(cli):
	try:
		text = cli("show vpc brief")
	except CantTell:
		# the command only exists once the feature is on
		if has(r"^feature vpc\b", cli.config()):
			raise
		return {"configured": False, "ok": False, "text": "vPC is not set up"}
	state, alive = find(r"^Peer status\s*:\s*(.+)$", text), find(r"^vPC keep-alive status\s*:\s*(.+)$", text)
	need(state and alive, "the state of its vPC peer")
	configured = not re.search(r"not configured|disabled", state + find(r"^vPC domain id\s*:\s*(.+)$", text), re.IGNORECASE)
	return {"configured": configured, "ok": "adjacency formed ok" in state and "alive" in alive and "not" not in alive, "text": "vPC peer: %s, keep-alive: %s" % (state, alive)}


def nxPorts(cli):
	rows = re.findall(r"^((?:Eth|mgmt|Po|port-channel|Vlan|Lo)\S*)\s+.*?\b(connected|notconnec\w*|down|disabled|sfpAbsent|xcvrAbsen\w*|channelDo\w*|noOperMem|suspnd\w*|err\S*|linkFlapE\w*)\s+(?=\d|routed|trunk|f-path|--)", cli("show interface status"), re.MULTILINE)
	return need({name: state == "connected" for name, state in rows}, "the list of interfaces")


def linesLeft(text):
	return [line for line in text.split("\n") if line.strip() and not re.match(r"\s*(?:!|---\s|\*\*\*\s|\+\+\+\s)", line)]


NXOS = {
	"identity": nxIdentity, "clock": nxClock, "logging": lambda cli: every(r"^logging server (\S+)", cli.config()), "access": nxAccess,
	"signin": lambda cli: every(r"^aaa authentication login default group (\S+)", cli.config()), "saved": lambda cli: not linesLeft(cli("show running-config diff", 180)), "health": nxHealth, "peer": nxPeer, "ports": nxPorts,
}


# ------------------------------------------------------------ Cisco IOS XR
def xrIdentity(cli):
	text = cli("show version")
	return identity("Cisco IOS XR", find(r"^Cisco IOS XR Software, Version ([^\s\[]+)", text), find(r"^\s*cisco (?!IOS)(\S+(?: Series)?)", text), find(r"^hostname (\S+)", cli.config()))


def xrAccess(cli):
	config = cli.config()
	return {"telnet": has(r"^telnet (?:vrf \S+ )?(?:ipv4|ipv6) server", config), "http": has(r"^http server(?! ssl)", config), "snmp": every(r"^snmp-server community (?:clear )?(\S+)", config)}


def xrPeer(cli):
	text = cli("show redundancy summary")
	rows = re.findall(r"^\s*(\S+\(A\))\s+(\S+)(?:\s+\((.*?)\))?", text, re.MULTILINE)
	need(rows, "the state of its standby")
	configured = any(re.match(r"\d", peer) for _, peer, _ in rows)
	return {"configured": configured, "ok": configured and all("Node Ready" in state and "Not" not in state for _, _, state in rows), "text": "; ".join("%s, standby %s %s" % row for row in rows).strip()}


XR = {
	"identity": xrIdentity, "clock": ntpStatus, "logging": lambda cli: every(r"^logging (?:host )?([0-9a-f]*[.:][0-9a-f.:]+)", cli.config()), "access": xrAccess,
	"signin": lambda cli: every(r"^aaa authentication login \S+ group (\S+)", cli.config()), "saved": lambda cli: None,
	"health": lambda cli: states(cli.first("show environment all", "show environment", "admin show environment"), find(r"five minutes: (\d+)%", cli("show processes cpu | include CPU utilization"))),
	"peer": xrPeer, "ports": lambda cli: interfaceTable(cli("show interfaces description")),
}


# ------------------------------------------------------------ Cisco ASA
def asaIdentity(cli):
	text = cli("show version")
	return identity("Cisco ASA", find(r"^Cisco Adaptive Security Appliance Software Version (\S+)", text), find(r"^Hardware:\s+([^\s,]+)", text), find(r"^(\S+) up \d", text), find(r"^Serial Number:\s*(\S+)", text))


def asaSaved(cli):
	mark = lambda command: need(find(r"^Cryptochecksum:\s*(\S+)", cli.config(command)), "the checksum of its configuration")
	return mark("show running-config") == mark("show startup-config")


def asaSignin(cli):
	return [group for group in every(r"^aaa authentication (?:ssh|http|enable) console (\S+)", cli.config()) if group.upper() != "LOCAL"]


def asaPeer(cli):
	text = cli("show failover")
	if has(r"^Failover Off", text):
		return {"configured": False, "ok": False, "text": "failover is off"}
	need(has(r"^Failover On", text), "the state of its failover")
	mate = find(r"^\s*Other host:\s*(.+)$", text)
	return {"configured": True, "ok": re.search(r"Standby Ready|- Active", mate) is not None, "text": "other unit: %s" % (mate or "unknown")}


def asaHealth(cli):
	cpu = find(r"5 minutes: (\d+)%", cli("show cpu usage"))
	try:
		text = cli("show environment")
	except CantTell:
		if not re.match(r"ASAv", asaIdentity(cli)["model"], re.IGNORECASE):
			raise
		# a virtual one has no fans or power supplies
		text = "virtual: ok"
	return states(text, cpu)


ASA = {
	"identity": asaIdentity, "clock": ntpStatus, "logging": lambda cli: every(r"^logging host \S+ (\S+)", cli.config()) if has(r"^logging enable", cli.config()) else [],
	"access": lambda cli: {"telnet": has(r"^telnet [\d.:a-f]+[ /]", cli.config()), "http": False, "snmp": every(r"^snmp-server community (\S+)|^snmp-server host \S+ \S+ community (?:\d )?\S+", cli.config())},
	"signin": asaSignin, "saved": asaSaved, "health": asaHealth, "peer": asaPeer, "ports": lambda cli: interfaceTable(cli("show interface ip brief")),
}


# ------------------------------------------------------------ Juniper Junos
def junosConfig(cli):
	"""The configuration as set lines, with the groups it applies written out and without what is deactivated."""
	lines = cli.config("show configuration | display set", r"(?m)^set (?:version|system)").split("\n")
	applied = {name.strip('"') for line in lines for part in [re.match(r"set (?:.* )?apply-groups (.+)$", line)] if part for name in re.findall(r"[^\s\[\]]+", part.group(1))}
	if "${node}" in applied:
		# each half of a cluster has a group of its own
		applied |= {"node0", "node1"}
	lines += ["set " + part.group(2) for line in lines for part in [re.match(r"set groups (\S+) (.+)$", line)] if part and part.group(1) in applied]
	off = tuple("set " + line[11:].strip() for line in lines if line.startswith("deactivate "))
	return "\n".join(line for line in lines if not any(line == item or line.startswith(item + " ") for item in off))


def junosIdentity(cli):
	text = cli("show version")
	version = find(r"^Junos:\s+(\S+)", text) or find(r"^JUNOS .*?\[([^\]]+)\]", text)
	return identity("Junos OS Evolved" if "-EVO" in version.upper() else "Junos OS", version, find(r"^Model:\s+(\S+)", text), find(r"^Hostname:\s+(\S+)", text))


def junosClock(cli):
	text = cli("show ntp associations no-resolve")
	need(has(r"remote\s+refid", text) or not text.strip(), "the state of its clock")
	server = find(r"^\s*\*\s*(\S+)", text)
	return bool(server), "from %s" % server if server else "no server is selected"


def junosAccess(cli):
	config = junosConfig(cli)
	return {"telnet": has(r"^set system services telnet\b", config), "http": has(r"^set system services web-management http(?:\s|$)", config), "snmp": every(r"^set snmp (?:.* )?community (\S+)", config)}


def junosHealth(cli):
	problems, seen = [], 0
	for command in ("show chassis alarms", "show system alarms"):
		text = cli(command)
		need(has(r"no alarms|alarms? currently active", text), "the list of alarms")
		seen += 1
		problems += [" ".join(line.split()) for line in text.split("\n") if re.search(r"\b(?:Major|Minor)\b", line)]
	text = cli("show chassis routing-engine")
	idle = find(r"^\s*Idle\s+(\d+) percent", text)
	return {"problems": problems, "seen": seen, "cpu": 100 - float(idle) if idle else None, "memory": percent(find(r"^\s*Memory utilization\s+(\d+) percent", text))}


def junosPeer(cli):
	try:
		text = cli("show chassis cluster status")
	except CantTell:
		# only SRX firewalls have clusters
		return {"configured": False, "ok": False, "text": "this model has no cluster"}
	if has(r"cluster is not enabled", text):
		return {"configured": False, "ok": False, "text": "no cluster"}
	rows = re.findall(r"^(node\d+)\s+(\d+)\s+(\S+)", text, re.MULTILINE)
	need(rows, "the state of its cluster")
	bad = ["%s is %s" % (node, state) for node, priority, state in rows if state.lower() not in ("primary", "secondary") or priority == "0"]
	return {"configured": True, "ok": not bad and len({row[0] for row in rows}) > 1, "text": ", ".join(bad) or ", ".join("%s %s" % (node, state) for node, _, state in rows[:2])}


def junosSignin(cli):
	return [method for method in every(r"^set system authentication-order (\S+)", junosConfig(cli)) if method != "password"]


JUNOS = {
	"identity": junosIdentity, "clock": junosClock, "logging": lambda cli: every(r"^set system syslog host (\S+)", junosConfig(cli)), "access": junosAccess, "signin": junosSignin,
	"saved": lambda cli: None, "health": junosHealth, "peer": junosPeer, "ports": lambda cli: interfaceTable(cli("show interfaces terse")),
}


# ------------------------------------------------------------ Arista EOS
def eosIdentity(cli):
	text = cli("show version")
	return identity("Arista EOS", find(r"^Software image version:\s+([\w.]+)", text), find(r"^Arista (\S+)", text), find(r"^Hostname:\s+(\S+)", cli("show hostname")), find(r"^Serial number:\s*(\S+)", text))


def eosClock(cli):
	text = cli("show ntp status")
	if has(r"^synchroni[sz]ed", text):
		return True, find(r"^synchroni[sz]ed to (.+)$", text)
	need(has(r"unsynchroni[sz]ed|disabled", text), "the state of its clock")
	return False, " ".join(text.split("\n")[0].split())


def eosAccess(cli):
	config = cli.config()
	block = lambda name: find(r"^%s\n((?:[ \t]+[^\n]*\n?)*)" % name, config + "\n")
	return {"telnet": has(r"^\s*no shutdown", block("management telnet")), "http": has(r"^\s*protocol http(?:\s|$)", block("management api http-commands")), "snmp": every(r"^snmp-server community (?:\d )?(\S+)", config)}


def eosHealth(cli):
	texts = [cli.first("show system environment " + part, "show environment " + part) for part in ("power", "cooling", "temperature")]
	idle = find(r"([\d.]+)\s*%?\s*id\b", cli("show processes top once"))
	total, free = (find(r"^%s memory:\s+(\d+)" % word, cli("show version")) for word in ("Total", "Free"))
	virtual = re.search(r"cEOS|vEOS", eosIdentity(cli)["model"], re.IGNORECASE)
	return states("virtual: ok" if virtual else "\n".join(texts), 100 - float(idle) if idle else None, 100 - 100 * int(free) / int(total) if total and free and int(total) else None)


def eosPeer(cli):
	text = cli("show mlag")
	state = need(find(r"^state\s*:\s*(\S+)", text), "the state of MLAG")
	if state.lower() in ("disabled", "inactive") and not find(r"^domain-id\s*:[ \t]*(\S+)", text):
		return {"configured": False, "ok": False, "text": "MLAG is not set up"}
	negotiation, link = find(r"^negotiation status\s*:\s*(\S+)", text), find(r"^peer-link status\s*:\s*(\S+)", text)
	return {"configured": True, "ok": (state.lower(), negotiation.lower(), link.lower()) == ("active", "connected", "up"), "text": "MLAG %s, negotiation %s, peer link %s" % (state, negotiation or "unknown", link or "unknown")}


EOS = {
	"identity": eosIdentity, "clock": eosClock, "logging": lambda cli: every(r"^logging (?:vrf \S+ )?host (\S+)", cli.config()), "access": eosAccess,
	"signin": lambda cli: every(r"^aaa authentication login default group (\S+)", cli.config()), "saved": lambda cli: not linesLeft(cli("show running-config diffs", 180)), "health": eosHealth, "peer": eosPeer,
	"ports": lambda cli: interfaceTable(cli("show interfaces description")),
}


# ------------------------------------------------------------ Palo Alto PAN-OS: the same XML over ssh and over the API
def panXml(cli, command, maybeEmpty=False):
	text = cli(command, 180)
	at = text.find("<response")
	# a document type could make the reader expand text without end
	if at < 0 or "<!DOCTYPE" in text or "<!ENTITY" in text:
		raise CantTell("The firewall answered, but not with the XML that was asked for.")
	try:
		root = ElementTree.fromstring(text[at:text.rindex(">") + 1])
	except ElementTree.ParseError as error:
		raise CantTell("The firewall's answer to \"%s\" could not be read." % command) from error
	if root.get("status") not in (None, "success"):
		raise CantTell("The firewall did not accept \"%s\": %s" % (command, " ".join("".join(root.itertext()).split())[:200]))
	result = root.find("result")
	# an element without others inside counts as false, so ask for None
	if result is None or not len(result) and not (result.text or "").strip():
		if maybeEmpty:
			return ElementTree.Element("nothing")
		raise CantTell("The firewall gave an empty answer to \"%s\"." % command)
	return result


def panConfig(cli):
	result = panXml(cli, "show config running")
	config = result if result.find("devices") is not None else result.find("config")
	if config is None or config.find("devices") is None:
		raise CantTell("The firewall did not show its configuration. The account may only see part of it.")
	if config.find(".//deviceconfig/system/panorama") is None and config.find(".//deviceconfig/system/panorama-server") is None:
		return config
	# what Panorama pushed is not in the running configuration
	both = ElementTree.Element("both")
	both.extend([config, panXml(cli, "show config pushed-template", maybeEmpty=True)])
	return both


def words(node, path):
	return ((node.findtext(path) if node is not None else "") or "").strip()


def panIdentity(cli):
	info = panXml(cli, "show system info").find("system")
	return identity("Palo Alto PAN-OS", words(info, "sw-version"), words(info, "model"), words(info, "hostname"), words(info, "serial"))


def panClock(cli):
	result = panXml(cli, "show ntp")
	source = need(words(result, "synched"), "the state of its clock")
	return source.upper() not in ("LOCAL", "NONE", "NO"), "runs on its own clock" if source.upper() == "LOCAL" else "from " + source


def panLogging(cli):
	config = panConfig(cli)
	servers = [words(entry, ".") for entry in config.findall(".//log-settings/syslog/entry/server/entry/server")]
	return list(dict.fromkeys(servers)) + list(dict.fromkeys("Panorama " + words(node, ".") for node in config.findall(".//deviceconfig/system//panorama-server")))


def panAccess(cli):
	config = panConfig(cli)
	services = config.findall(".//deviceconfig/system/service")
	profiles = config.findall(".//network/profiles/interface-management-profile/entry")
	on = lambda name: any(words(service, "disable-" + name) == "no" for service in services) or any(words(profile, name) == "yes" for profile in profiles)
	return {"telnet": on("telnet"), "http": on("http"), "snmp": [words(node, ".") for node in config.findall(".//snmp-setting/access-setting/version/v2c/snmp-community-string")]}


def panHealth(cli):
	problems, seen = [], 0
	try:
		sensors = panXml(cli, "show system environmentals")
	except CantTell:
		if not panIdentity(cli)["model"].upper().startswith("PA-VM"):
			raise
		# a virtual firewall has no sensors
		sensors, seen = ElementTree.Element("none"), 1
	for entry in sensors.iter("entry"):
		if entry.find("alarm") is not None:
			seen += 1
			if words(entry, "alarm").lower() == "true":
				problems.append("%s %s" % (words(entry, "description") or "Sensor", "raised an alarm"))
	use = "".join(panXml(cli, "show system resources").itertext())
	idle = find(r"([\d.]+)\s*%?\s*id\b", use)
	return {"problems": problems, "seen": seen, "cpu": 100 - float(idle) if idle else None, "memory": None}


def panPeer(cli):
	result = panXml(cli, "show high-availability state")
	enabled = need(words(result, "enabled"), "the state of high availability")
	if enabled != "yes":
		return {"configured": False, "ok": False, "text": "high availability is off"}
	local, peer = words(result, "group/local-info/state"), words(result, "group/peer-info/state")
	link, sync = words(result, "group/peer-info/conn-status"), words(result, "group/running-sync")
	pair = {local.lower(), peer.lower()}
	ok = link == "up" and sync in ("synchronized", "") and (pair == {"active", "passive"} or pair == {"active-primary", "active-secondary"})
	return {"configured": True, "ok": ok, "text": "this one %s, peer %s, link %s, configuration %s" % (local or "unknown", peer or "unknown", link or "unknown", sync or "unknown")}


def panSignin(cli):
	config = panConfig(cli)
	profile = words(config, ".//deviceconfig/system/authentication-profile")
	kinds = [node.tag for entry in config.iterfind(".//authentication-profile/entry") if entry.get("name") == profile for node in entry.findall("method/*")]
	return [kind for kind in kinds if kind not in ("local-database", "none")]


def panSaved(cli):
	answer = "".join(panXml(cli, "check pending-changes").itertext()).strip().lower()
	need(answer in ("yes", "no"), "whether changes wait for a commit")
	return answer == "no"


def panPorts(cli):
	return need({words(entry, "name"): words(entry, "state") == "up" for entry in panXml(cli, "show interface all").iterfind("hw/entry") if words(entry, "name")}, "the list of interfaces")


PANOS = {"identity": panIdentity, "clock": panClock, "logging": panLogging, "access": panAccess, "signin": panSignin, "saved": panSaved, "health": panHealth, "peer": panPeer, "ports": panPorts}


# ------------------------------------------------------------ Fortinet FortiOS, command line
def fortiIdentity(cli):
	text = cli("get system status")
	return identity("Fortinet FortiOS", find(r"^Version:\s+\S+\s+v([\d.]+)", text), find(r"^Version:\s+(\S+)", text), find(r"^Hostname:\s+(\S+)", text), find(r"^Serial-Number:\s+(\S+)", text))


def fortiClock(cli):
	text = cli("diagnose sys ntp status")
	state = need(find(r"synchronized:\s*(yes|no)", text), "the state of its clock")
	return state == "yes" and not has(r"ntpsync:\s*disabled", text), "from %s" % find(r"server\(([^)]+)\).*selected", text, "an unnamed server") if state == "yes" else "not synchronized"


def fortiLogging(cli):
	servers = []
	for place in ("syslogd", "syslogd2", "syslogd3", "syslogd4", "fortianalyzer", "fortianalyzer2", "fortianalyzer3", "fortianalyzer-cloud"):
		try:
			text = cli("show full-configuration log %s setting" % place)
		except CantTell:
			# not every model has all of them, but every one has the first
			if place == "syslogd":
				raise
			continue
		if has(r"^\s*set status enable", text):
			servers.append(find(r"^\s*set server \"?([^\"\s]+)", text) or place)
	return servers


def fortiAccess(cli):
	text = cli("show system interface")
	ways = every(r"^\s*set allowaccess (.+)$", text)
	need("config system interface" in text, "the ways in to its interfaces")
	on = {way for line in ways for way in line.lower().split()}
	return {"telnet": "telnet" in on, "http": "http" in on, "snmp": every(r"^\s*set name \"?([^\"\n]+)", cli("show system snmp community"))}


def fortiHealth(cli):
	use = cli("get system performance status")
	idle, memory = find(r"^CPU states:.*?(\d+)% idle", use), find(r"^Memory:.*used \(([\d.]+)%\)", use)
	try:
		text = cli("execute sensor list")
		rows = re.findall(r"^\s*\d+\s+(.+?)\s+alarm=(\d)", text, re.MULTILINE)
	except CantTell:
		rows = []
	# small and virtual models have no sensors, then processor and memory are all there is to read
	return {"problems": ["%s raised an alarm" % " ".join(name.split()) for name, alarm in rows if alarm != "0"], "seen": len(rows) + bool(idle), "cpu": 100 - float(idle) if idle else None, "memory": percent(memory)}


def fortiPeer(cli):
	mode = need(find(r"^Current HA mode:\s*(.+)$", cli("get system status")), "its HA mode")
	if mode.lower().startswith("standalone"):
		return {"configured": False, "ok": False, "text": "standalone"}
	text = cli("get system ha status")
	health, apart = find(r"^HA Health Status:\s*(\S+)", text), has(r"out-of-sync", text)
	members = len(every(r"^(?:Primary|Secondary|Master|Slave)\s*:\s*([^,]+),", text))
	return {"configured": True, "ok": health.upper() == "OK" and not apart and members > 1, "text": "health %s, %s in the cluster%s" % (health or "not OK", "%d members" % members, ", configuration out of sync" if apart else "")}


def fortiSaved(cli):
	mode = find(r"^\s*set cfg-save (\S+)", cli("show full-configuration system global"), "automatic")
	if mode != "automatic":
		raise CantTell("This FortiGate is set to save by hand (cfg-save %s), and it does not say whether something waits to be saved." % mode)
	return None


def fortiPorts(cli):
	return need({name: state == "up" for name, state in re.findall(r"==\s*\[([^\]]+)\][^=]*?status:\s*(\S+)", cli("get system interface physical"))}, "the list of interfaces")


FORTIOS = {
	"identity": fortiIdentity, "clock": fortiClock, "logging": fortiLogging, "access": fortiAccess, "signin": lambda cli: ["remote sign-in"] if has(r"^\s*set remote-auth enable", cli("show system admin")) else [],
	"saved": fortiSaved, "health": fortiHealth, "peer": fortiPeer, "ports": fortiPorts,
}


# ------------------------------------------------------------ Fortinet FortiOS, REST API. `ask` returns the JSON of a path
def results(answer):
	found = answer.get("results") if isinstance(answer, dict) else None
	if found is None:
		raise CantTell("The FortiGate answered without results. The API account may not be allowed to see this.")
	return found


def fortiApiIdentity(ask):
	answer = ask("monitor/system/status")
	info = results(answer)
	return identity("Fortinet FortiOS", str(answer.get("version", "")).lstrip("v"), " ".join(filter(None, (info.get("model_name"), info.get("model_number")))) or str(info.get("model", "")), info.get("hostname", ""), answer.get("serial", ""))


def fortiApiClock(ask):
	rows = results(ask("monitor/system/ntp/status"))
	need(isinstance(rows, list) and rows and all("selected" in row or "reachable" in row for row in rows), "the state of its clock")
	server = next((row.get("server") or row.get("ip") for row in rows if row.get("selected")), None)
	return server is not None, "from %s" % server if server else "no server is selected"


def fortiApiLogging(ask):
	servers = []
	for place in ("syslogd", "syslogd2", "fortianalyzer", "fortianalyzer2"):
		found = results(ask("cmdb/log.%s/setting" % place))
		if found.get("status") == "enable":
			servers.append(found.get("server") or place)
	return servers


def fortiApiAccess(ask):
	rows = need(results(ask("cmdb/system/interface")), "the ways in to its interfaces")
	on = {way for row in rows for way in str(row.get("allowaccess", "")).lower().split()}
	return {"telnet": "telnet" in on, "http": "http" in on, "snmp": [str(row.get("name", "")) for row in results(ask("cmdb/system.snmp/community"))]}


def fortiApiHealth(ask):
	use = results(ask("monitor/system/resource/usage"))
	now = lambda name: next((float(row["current"]) for row in use.get(name, []) if "current" in row), None)
	try:
		sensors = [row for row in results(ask("monitor/system/sensor-info")) if "alarm" in row]
	except CantTell:
		sensors = []
	return {"problems": ["%s raised an alarm" % row.get("name", "A sensor") for row in sensors if row["alarm"]], "seen": len(sensors) + (now("cpu") is not None), "cpu": now("cpu"), "memory": now("mem")}


def fortiApiPeer(ask):
	mode = results(ask("cmdb/system/ha")).get("mode", "")
	if need(mode, "its HA mode") == "standalone":
		return {"configured": False, "ok": False, "text": "standalone"}
	sums = [json.dumps(row.get("checksum"), sort_keys=True) for row in results(ask("monitor/system/ha-checksums"))]
	return {"configured": True, "ok": len(sums) > 1 and len(set(sums)) == 1 and sums[0] != "null", "text": "%d members, configuration %s" % (len(sums), "in sync" if len(set(sums)) == 1 else "out of sync")}


def fortiApiSaved(ask):
	mode = need(results(ask("cmdb/system/global")).get("cfg-save"), "how it saves its configuration")
	if mode != "automatic":
		raise CantTell("This FortiGate is set to save by hand (cfg-save %s), and it does not say whether something waits to be saved." % mode)
	return None


def fortiApiPorts(ask):
	rows = results(ask("monitor/system/interface"))
	return need({name: bool(row.get("link")) for name, row in rows.items() if isinstance(row, dict)}, "the list of interfaces")


FORTIOS_API = {
	"identity": fortiApiIdentity, "clock": fortiApiClock, "logging": fortiApiLogging, "access": fortiApiAccess, "signin": lambda ask: ["remote sign-in"] if any(row.get("remote-auth") == "enable" for row in results(ask("cmdb/system/admin"))) else [],
	"saved": fortiApiSaved, "health": fortiApiHealth, "peer": fortiApiPeer, "ports": fortiApiPorts,
}


# ------------------------------------------------------------ Aruba AOS-CX
def cxIdentity(cli):
	version, system = cli("show version"), cli("show system")
	return identity("Aruba AOS-CX", re.sub(r"^[A-Z]+\.", "", find(r"^Version\s*:\s*(\S+)", version)), find(r"^Product Name\s*:\s*(.+)$", system), find(r"^Hostname\s*:\s*(\S+)", system), find(r"^Chassis Serial Nbr\s*:\s*(\S+)", system))


def cxClock(cli):
	text = cli("show ntp associations")
	need(has(r"REF-?ID", text), "the state of its clock")
	server = find(r"^\s*\*\s*\d+\s+(\S+)", text)
	return bool(server), "from %s" % server if server else "no server is selected"


def cxHealth(cli):
	system = cli("show system")
	return states("\n".join(cli("show environment " + part) for part in ("power-supply", "fan", "temperature")), find(r"^CPU Util.*?:\s*(\d+)", system), find(r"^Memory Usage.*?:\s*(\d+)", system))


def cxPeer(cli):
	try:
		text = cli("show vsx status")
	except CantTell:
		return {"configured": False, "ok": False, "text": "this model has no VSX"}
	if has(r"not configured", text) and not has(r"^\s*ISL channel", text):
		return {"configured": False, "ok": False, "text": "VSX is not set up"}
	link, sync = find(r"^\s*ISL channel\s*:\s*(\S+)", text), find(r"^\s*Config Sync Status\s*:\s*(\S+)", text)
	need(link, "the state of its VSX peer")
	return {"configured": True, "ok": link.lower() == "in-sync" and sync.lower() in ("in-sync", ""), "text": "VSX link %s, configuration %s" % (link, sync or "unknown")}


def cxAccess(cli):
	config = cli.config()
	names = every(r"^snmp-server community (\S+)", config)
	if not names and has(r"^snmp-server vrf", config) and not has(r"^snmp-server snmpv3-only", config):
		# SNMP that is on without a name of its own answers to public
		names = ["public"]
	return {"telnet": has(r"^telnet server\b", config), "http": False, "snmp": names}


CX = {
	"identity": cxIdentity, "clock": cxClock, "logging": lambda cli: every(r"^logging ((?!facility|filter|console|persistent|threshold|audit)\S*[.:]\S+)", cli.config()),
	"access": cxAccess,
	"signin": lambda cli: every(r"^aaa authentication login (?:default|ssh|https-server|console) group (?:local )?((?!local)\S+)", cli.config()),
	"saved": lambda cli: same(cli.config(), cli.config("show startup-config")), "health": cxHealth, "peer": cxPeer,
	"ports": lambda cli: need({name: state == "up" for name, state in re.findall(r"^\s*(?:Interface|Aggregate) (\S+) is (\w+)", cli("show interface"), re.MULTILINE)}, "the list of interfaces"),
}


# ------------------------------------------------------------ Aruba AOS-S and HP ProCurve
def aosIdentity(cli):
	system, config = cli("show system"), cli.config()
	return identity("Aruba AOS-S", re.sub(r"^[A-Z]+\.", "", find(r"Software revision\s*:\s*(\S+)", system)), find(r"^; (\S+) Configuration Editor", config), find(r"System Name\s*:\s*(\S+)", system), find(r"Serial Number\s*:\s*(\S+)", system))


def aosClock(cli):
	text = cli("show ntp status")
	state = need(find(r"Synchronization Status\s*:\s*(\S+)", text), "the state of its clock. The tool reads NTP on this make, not SNTP or TimeP")
	return state.lower() == "synchronized", state.lower()


def aosAccess(cli):
	config = cli.config()
	# on this make both are on until a line turns them off
	return {"telnet": not has(r"^no telnet-server", config), "http": not has(r"^no web-management(?: plaintext)?\s*$", config), "snmp": every(r"^snmp-server community \"?([^\"\s]+)", config)}


def aosSaved(cli):
	text = cli("show running-config status")
	if has(r"\b(?:is )?(?:not (?:the )?same|different|changed|needs? to be saved)\b", text):
		return False
	need(has(r"\bsame\b", text), "whether its configuration is saved")
	return True


def aosHealth(cli):
	return states("\n".join(cli(command) for command in ("show system power-supply", "show system fans", "show system temperature")), find(r"CPU Util[^:]*:\s*(\d+)", cli("show system")))


def aosPorts(cli):
	return need({name: enabled == "Yes" and state == "Up" for name, enabled, state in re.findall(r"^\s+(\S+?)\*?\s+\S*\s*\|\s+(?:Yes|No)\s+(Yes|No)\s+(Up|Down)\b", cli("show interfaces brief"), re.MULTILINE)}, "the list of interfaces")


AOS = {
	"identity": aosIdentity, "clock": aosClock, "logging": lambda cli: every(r"^logging (\S*[.:]\S+)", cli.config()), "access": aosAccess, "signin": lambda cli: every(r"^aaa authentication ssh (?:login|enable) (?!local|public-key)(\S+)", cli.config()),
	"saved": aosSaved, "health": aosHealth, "ports": aosPorts,
	"peer": lambda cli: {"configured": False, "ok": False, "text": "stacks are not checked on this make"},
}


# ------------------------------------------------------------ Check Point Gaia
def gaiaConfig(cli):
	return cli.config("show configuration", r"(?m)^(?:set|add) ")


def gaiaIdentity(cli):
	try:
		asset = cli("show asset all")
	except CantTell:
		asset = ""
	return identity("Check Point Gaia", find(r"^Product version Check Point Gaia (\S+)", cli("show version all")), find(r"^Model:\s*(.+)$", asset) or find(r"^Platform:\s*(.+)$", asset), cli("show hostname").strip().split("\n")[-1].strip(), find(r"^Serial Number:\s*(\S+)", asset))


def gaiaClock(cli):
	text = cli("show ntp current").strip()
	if has(r"no server|not |disabled|unsynch", text):
		return False, "no server is selected"
	return True, "from " + need(find(r"([\w-]+(?:\.[\w-]+)+|[0-9a-f:]{6,})", text), "the state of its clock")


def gaiaHealth(cli):
	idle = find(r"([\d.]+)\s*%?\s*id\b", cli.first("show sysenv all", "show asset system")) or None
	text = cli.first("show sysenv all", "show asset system")
	return states("virtual: ok" if has(r"no hardware|not supported|virtual|vmware|hyper-v", text) else text, idle and 100 - float(idle))


def gaiaPeer(cli):
	text = cli("show cluster state")
	if has(r"HA module not started|not (?:a )?cluster|not configured", text):
		return {"configured": False, "ok": False, "text": "no cluster"}
	rows = re.findall(r"^\s*\d+\s+(?:\(local\)\s+)?\S+\s+\d+%\s+([A-Z]+(?:\([!FP]+\))?)", text, re.MULTILINE)
	need(rows, "the state of its cluster")
	return {"configured": True, "ok": len(rows) > 1 and all(state in ("ACTIVE", "STANDBY", "BACKUP") for state in rows), "text": "members: " + ", ".join(state.lower() for state in rows)}


def gaiaSaved(cli):
	text = need(find(r"\b((?:un)?saved)\b", cli("show config-state")), "whether its configuration is saved")
	return text.lower() == "saved"


GAIA = {
	"identity": gaiaIdentity, "clock": gaiaClock, "logging": lambda cli: every(r"^add syslog log-remote-address (\S+)", gaiaConfig(cli)),
	"access": lambda cli: {"telnet": has(r"^set net-access telnet on", gaiaConfig(cli)), "http": False, "snmp": every(r"^set snmp community (\S+)", gaiaConfig(cli)) if has(r"^set snmp agent on", gaiaConfig(cli)) else []},
	"signin": lambda cli: every(r"^add aaa (radius|tacacs)-servers", gaiaConfig(cli)), "saved": gaiaSaved, "health": gaiaHealth, "peer": gaiaPeer,
	"ports": lambda cli: need({name: "link up" in block for name, block in re.findall(r"^Interface (\S+)\n((?:(?!Interface )[^\n]*\n?)*)", cli("show interfaces all"), re.MULTILINE)}, "the list of interfaces"),
}


# ------------------------------------------------------------ F5 BIG-IP, REST API. `ask` returns the JSON of a path
def descriptions(node, found=None):
	"""{field: text} for every description in F5's nested statistics."""
	found = {} if found is None else found
	if isinstance(node, dict):
		for key, item in node.items():
			if isinstance(item, dict) and "description" in item:
				found.setdefault(key, []).append(str(item["description"]))
			elif isinstance(item, dict) and "value" in item and len(item) == 1:
				found.setdefault(key, []).append(str(item["value"]))
			else:
				descriptions(item, found)
	return found


def f5Identity(ask):
	found, box = descriptions(ask("sys/version")), ask("cm/device").get("items") or [{}]
	mine = next((row for row in box if row.get("selfDevice") in ("true", True)), box[0])
	return identity("F5 BIG-IP", found.get("Version", [""])[0], mine.get("marketingName") or mine.get("platformId", ""), mine.get("hostname") or mine.get("name", ""), mine.get("chassisId", ""))


def f5Clock(ask):
	need(ask("sys/ntp"), "its clock settings")
	# the one question here that is not a plain read: F5 only shows the clock's state through its own ntpq program
	text = str(ask("util/bash", {"command": "run", "utilCmdArgs": "-c 'ntpq -np'"}).get("commandResult", ""))
	need("refid" in text, "the state of its clock")
	server = find(r"^\*(\S+)", text)
	return bool(server), "from %s" % server if server else "no server is selected"


def f5Access(ask):
	found = ask("sys/snmp/communities")
	need("kind" in found, "its SNMP settings")
	items = found.get("items") or []
	return {"telnet": False, "http": False, "snmp": [row.get("communityName", "") for row in items]}


def f5Health(ask):
	found = descriptions(ask("sys/hardware"))
	model = " ".join(found.get("marketingName", []))
	state = [text for key in ("status", "fanStatus", "psStatus") for text in found.get(key, [])]
	if not state and "virtual" in model.lower():
		state = ["up"]
	return {"problems": ["A power supply or fan reports: %s" % text for text in state if text.lower() not in ("up", "good", "ok", "not-present", "present")], "seen": len(state), "cpu": None, "memory": None}


def f5Peer(ask):
	sync = need(" ".join(descriptions(ask("cm/sync-status")).get("status", [])[:1]), "its sync state")
	if sync.lower() == "standalone":
		return {"configured": False, "ok": False, "text": "standalone"}
	state = " ".join(descriptions(ask("cm/failover-status")).get("status", [])[:1])
	return {"configured": True, "ok": sync.lower() == "in sync" and state.upper() in ("ACTIVE", "STANDBY"), "text": "%s, %s" % (state.lower() or "unknown", sync.lower())}


def f5Signin(ask):
	kind = need(ask("auth/source").get("type"), "where its accounts come from")
	return [] if kind == "local" else [kind]


def f5Saved(ask):
	raise CantTell("BIG-IP does not say over its API whether changes are saved. Save them with tmsh save sys config, and leave this gate out for this make.")


F5 = {
	"identity": f5Identity, "clock": f5Clock, "logging": lambda ask: [row.get("host", "") for row in ask("sys/syslog").get("remoteServers") or []], "access": f5Access, "signin": f5Signin, "saved": f5Saved, "health": f5Health, "peer": f5Peer,
	"ports": lambda ask: need({name: state == "up" for name, state in zip(descriptions(ask("net/interface/stats")).get("tmName", []), descriptions(ask("net/interface/stats")).get("status", []))}, "the list of interfaces"),
}


# ------------------------------------------------------------ Cisco Meraki, dashboard API. The host is the device's serial number
def merakiIdentity(ask):
	box = ask("devices/{serial}")
	firmware = need(box.get("firmware"), "the firmware version")
	return identity("Cisco Meraki", ".".join(re.findall(r"\d+", firmware)), box.get("model", ""), box.get("name") or box.get("serial", ""), box.get("serial", ""))


def merakiNetwork(ask):
	return need(ask("devices/{serial}").get("networkId"), "which network it belongs to")


def merakiHealth(ask):
	place = ask("networks/" + merakiNetwork(ask))["organizationId"]
	rows = ask("organizations/%s/devices/availabilities?serials[]={serial}" % place)
	state = need(rows and rows[0].get("status"), "whether it is online")
	return {"problems": [] if state == "online" else ["The dashboard says it is %s" % state], "seen": 1, "cpu": None, "memory": None}


def merakiAccess(ask):
	found = ask("networks/%s/snmp" % merakiNetwork(ask))
	need("access" in found, "its SNMP settings")
	return {"telnet": False, "http": False, "snmp": [found.get("communityString") or "unnamed"] if found["access"] == "community" else []}


def merakiSignin(ask):
	place = ask("networks/" + merakiNetwork(ask))["organizationId"]
	return ["SAML"] if ask("organizations/%s/saml" % place).get("enabled") else []


def merakiPorts(ask):
	if not merakiIdentity(ask)["model"].upper().startswith(("MS", "C9")):
		raise CantTell("Ports are only read from Meraki switches.")
	return need({str(row["portId"]): row.get("status", "").lower() == "connected" for row in ask("devices/{serial}/switch/ports/statuses")}, "the list of ports")


MERAKI = {
	"identity": merakiIdentity, "clock": lambda ask: (True, "kept by the Meraki cloud"), "logging": lambda ask: [row.get("host", "") for row in ask("networks/%s/syslogServers" % merakiNetwork(ask)).get("servers") or []],
	"access": merakiAccess, "signin": merakiSignin, "saved": lambda ask: None, "health": merakiHealth, "peer": lambda ask: {"configured": False, "ok": False, "text": "warm spares are not checked over the dashboard"}, "ports": merakiPorts,
}


# ------------------------------------------------------------ SNMP, any make
def snmpIdentity(client):
	about, named = ("" if item is None else item.decode("utf-8", "replace") if isinstance(item, bytes) else str(item) for item in client.get("1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0"))
	need(about, "its description")
	kind = detect(about)
	version = ""
	if kind:
		pattern = {
			"cisco-ios": r"Version ([^\s,]+)", "cisco-nxos": r"Version ([^\s,]+)", "cisco-xr": r"Version ([^\s,\[]+)", "cisco-asa": r"Version (\S+)", "juniper-junos": r"JUNOS (\S+?),? ", "arista-eos": r"EOS version (\S+)",
			"aruba-cx": r"[A-Z]{2}\.([\d.]+)", "aruba-aos": r"revision [A-Z]+\.([\d.]+)", "f5-bigip": r"BIG-IP software release ([\d.]+)",
		}.get(kind)
		version = find(pattern, about + " ") if pattern else ""
	if not version:
		# the software revision of the chassis, for the makes that fill it in
		rows = client.walk("1.3.6.1.2.1.47.1.1.1.1.10")
		version = next((text for text in (item.decode("utf-8", "replace").strip() for item in rows.values() if isinstance(item, bytes)) if re.search(r"\d+\.\d", text)), "")
	if kind == "cisco-ios" and "XE" in about:
		version = ".".join(part.lstrip("0") or "0" for part in version.split("."))
	name = {"cisco-ios": "Cisco IOS XE" if "XE" in about else "Cisco IOS"}.get(kind) or (KINDS[kind]["label"] if kind else about.split("\n")[0][:60])
	return {"name": name, "version": version, "model": "", "hostname": named, "serial": "", "kind": kind}


def snmpPorts(client):
	names, admin, running = (client.walk("1.3.6.1.2.1." + place) for place in ("31.1.1.1.1", "2.2.1.7", "2.2.1.8"))
	names = names or client.walk("1.3.6.1.2.1.2.2.1.2")
	return need({name.decode("utf-8", "replace"): running.get(at) == 1 and admin.get(at) == 1 for at, name in names.items() if isinstance(name, bytes)}, "the list of interfaces")


SNMP = {"identity": snmpIdentity, "ports": snmpPorts}


# ------------------------------------------------------------ the list
def detect(text):
	"""Which make a description or the answer to show version belongs to, None when it is not one we know."""
	for kind, pattern in (
		("cisco-nxos", r"NX-OS|Nexus Operating System"), ("cisco-xr", r"IOS XR"), ("cisco-asa", r"Adaptive Security Appliance"), ("cisco-ios", r"Cisco IOS|IOS-XE|Cisco Internetwork Operating System"), ("arista-eos", r"\bArista\b"), ("juniper-junos", r"\bjunos\b"),
		("aruba-cx", r"ArubaOS-CX|AOS-CX"), ("checkpoint-gaia", r"Check Point Gaia"), ("fortinet-fortios", r"FortiGate|FortiWiFi|FortiOS"), ("paloalto-panos", r"Palo Alto Networks|<sw-version>|^sw-version:"), ("aruba-aos", r"ProCurve|Aruba \S+ .*Switch|Image stamp:"), ("f5-bigip", r"BIG-IP"),
	):
		if has(pattern, text):
			return kind
	return None


# `cpe` is the name in the CVE list, `advice` where the maker says which version fixes what
KINDS = {
	"cisco-ios": {"label": "Cisco IOS or IOS XE", "cli": IOS, "setup": ["terminal length 0", "terminal width 0"], "advice": "https://sec.cloudapps.cisco.com/security/center/softwarechecker.x"},
	"cisco-nxos": {"label": "Cisco NX-OS", "cli": NXOS, "cliApi": "nxapi", "setup": ["terminal length 0", "terminal width 511"], "advice": "https://sec.cloudapps.cisco.com/security/center/softwarechecker.x"},
	"cisco-xr": {"label": "Cisco IOS XR", "cli": XR, "setup": ["terminal length 0", "terminal width 0"], "advice": "https://sec.cloudapps.cisco.com/security/center/softwarechecker.x"},
	"cisco-asa": {"label": "Cisco ASA", "cli": ASA, "setup": ["terminal pager 0"], "advice": "https://sec.cloudapps.cisco.com/security/center/softwarechecker.x"},
	"cisco-meraki": {"label": "Cisco Meraki", "api": MERAKI, "restApi": "meraki", "advice": "https://documentation.meraki.com/"},
	"juniper-junos": {"label": "Juniper Junos", "cli": JUNOS, "setup": ["set cli screen-length 0", "set cli screen-width 1024"], "advice": "https://supportportal.juniper.net/"},
	"arista-eos": {"label": "Arista EOS", "cli": EOS, "cliApi": "eapi", "setup": ["terminal length 0", "terminal width 32767"], "advice": "https://www.arista.com/en/support/advisories-notices"},
	"paloalto-panos": {"label": "Palo Alto PAN-OS", "cli": PANOS, "cliApi": "panos", "setup": ["set cli pager off", "set cli config-output-format xml", "set cli op-command-xml-output on"], "advice": "https://security.paloaltonetworks.com/"},
	"fortinet-fortios": {"label": "Fortinet FortiOS", "cli": FORTIOS, "api": FORTIOS_API, "restApi": "fortios", "setup": [], "advice": "https://www.fortiguard.com/psirt"},
	"aruba-cx": {"label": "Aruba AOS-CX", "cli": CX, "setup": ["no page"], "advice": "https://www.hpe.com/us/en/networking/security-advisories.html"},
	"aruba-aos": {"label": "Aruba AOS-S or HP ProCurve", "cli": AOS, "setup": ["no page"], "advice": "https://www.hpe.com/us/en/networking/security-advisories.html"},
	"checkpoint-gaia": {"label": "Check Point Gaia", "cli": GAIA, "setup": ["set clienv rows 0"], "advice": "https://support.checkpoint.com/"},
	"f5-bigip": {"label": "F5 BIG-IP", "api": F5, "restApi": "f5", "advice": "https://my.f5.com/manage/s/article/K9502"},
	"other": {"label": "Another make (SNMP)", "advice": ""},
}
CPES = {
	"Cisco IOS": ["cisco:ios"], "Cisco IOS XE": ["cisco:ios_xe"], "Cisco NX-OS": ["cisco:nx-os"], "Cisco IOS XR": ["cisco:ios_xr"], "Cisco ASA": ["cisco:adaptive_security_appliance_software"], "Junos OS": ["juniper:junos"], "Junos OS Evolved": ["juniper:junos_os_evolved"],
	"Arista EOS": ["arista:eos"], "Palo Alto PAN-OS": ["paloaltonetworks:pan-os"], "Fortinet FortiOS": ["fortinet:fortios"], "Aruba AOS-CX": ["hpe:arubaos-cx", "arubanetworks:arubaos-cx"], "Check Point Gaia": ["checkpoint:gaia_os", "checkpoint:quantum_security_gateway_firmware"],
	"Aruba AOS-S": ["arubanetworks:arubaos-switch", "hpe:arubaos-switch"],
	"F5 BIG-IP": ["f5:big-ip_local_traffic_manager", "f5:big-ip_access_policy_manager", "f5:big-ip_application_security_manager"],
}


def ways(kind):
	"""How this make can be asked, best first."""
	spec = KINDS[kind]
	return [way for way, there in (("api", "restApi" in spec or "cliApi" in spec), ("ssh", "setup" in spec), ("snmp", kind != "cisco-meraki")) if there]


def listed(version, name):
	"""A version the way the CVE list writes it."""
	if name.startswith("Junos"):
		# the last number is only the build of the same release
		return re.sub(r"-EVO$", "", re.sub(r"^(\d+\.\d+[RX]\d+(?:-[SD]\d+)?)[.\d]*", r"\1", version, flags=re.IGNORECASE), flags=re.IGNORECASE)
	return version
