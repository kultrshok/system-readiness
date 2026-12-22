#!/usr/bin/env python3
# network_gates: the gates for network devices and cloud appliances: their settings, their checks and the steps when one fails.
"""Every check asks the system for a topic (see platforms.py) or for the Azure side (see azure.py). CantTell means the device didn't say,
and that fails the gate like any other failure. gates.py merges TYPES, WHY and CHECKS into its own.
"""

import re
from datetime import timedelta

import cve_feed
import fixes
import platforms
import software
from common import NOTE, RED, WARNING, CantTell, option, plural, some

SKIP = option("skipOn", "Makes to leave out, one per line", "lines", [])
ONLY = option("onlyOn", "Only for these makes, one per line (empty = every make)", "lines", [])
ADMIN_PORTS = ["22 SSH", "23 Telnet", "80 HTTP", "161 SNMP", "443 HTTPS", "3389 Remote Desktop", "4443 HTTPS", "8080 HTTP", "8443 HTTPS", "10443 HTTPS"]
RECENT_YEARS = 3

TYPES = {
	"net_version": {"label": "Network device: approved software version", "options": [
		option("minVersions", "Lowest approved version, one per line: make, then the version", "lines", []), SKIP,
	]},
	"net_cves": {"label": "Network device: known CVEs", "options": [
		option("autoUpdate", "Download the newest CVE list before checking", "yesno", True),
		option("maxAgeDays", "Oldest acceptable CVE list, in days", "number", 7, low=1, high=90),
		option("minScore", "Lowest CVSS score that counts (0 = every CVE)", "number", 0, low=0, high=10),
		option("openSeverity", "CVEs that only hit some models, settings or modules, or name no version", "severity", WARNING),
		option("accepted", "Accepted CVEs, one per line: CVE number, then the reason", "lines", []), SKIP,
	]},
	"net_clock": {"label": "Network device: clock in sync", "options": [SKIP]},
	"net_logging": {"label": "Network device: logs sent to a server", "options": [
		option("servers", "Log servers it has to use, one per line (empty = any)", "lines", []), SKIP,
	]},
	"net_access": {"label": "Network device: safe ways in", "options": [
		option("communitySeverity", "SNMP v1 or v2c is on, with a name of its own", "severity", WARNING),
		option("probe", "Also try from here whether telnet answers", "yesno", True), SKIP,
	]},
	"net_signin": {"label": "Network device: central sign-in", "options": [SKIP]},
	"net_saved": {"label": "Network device: configuration saved", "options": [SKIP]},
	"net_health": {"label": "Network device: hardware and load", "options": [
		option("maxCpu", "Highest acceptable processor load, in percent", "number", 90, low=1, high=100),
		option("maxMemory", "Highest acceptable memory use, in percent", "number", 90, low=1, high=100),
		option("loadSeverity", "Processor or memory over the limit", "severity", WARNING), SKIP,
	]},
	"net_peer": {"label": "Network device: failover partner", "options": [
		option("needed", "Every device has to have a partner", "yesno", False), SKIP,
	]},
	"net_ports": {"label": "Network device: ports that have to be up", "options": [
		option("ports", "Port names, one per line", "lines", []), ONLY,
	]},
	"net_command": {"label": "Network device: your own show command", "options": [
		option("command", "Command that only looks (show, get or display)", "text", "", required=True),
		option("mustContain", "The answer has to contain, one per line", "lines", []),
		option("mustNotContain", "The answer must not contain, one per line", "lines", []), ONLY,
	]},
	"net_oid": {"label": "Network device: your own SNMP value", "options": [
		option("oid", "OID, in numbers", "text", "", required=True),
		option("compare", "The value has to be", "choice", "equal to", choices=["equal to", "at least", "at most", "containing"]),
		option("expected", "This", "text", "", required=True), ONLY,
	]},
	"cloud_state": {"label": "Azure: running and healthy", "options": [
		option("azureOnlySeverity", "Only looked at from Azure, not on the device itself", "severity", WARNING),
	]},
	"cloud_exposure": {"label": "Azure: management not open to the internet", "options": [
		option("ports", "Ports to look at, one per line: number, then what it is", "lines", ADMIN_PORTS),
		option("ignoreNics", "Network cards that serve the public, one per line", "lines", []),
	]},
	"cloud_forwarding": {"label": "Azure: traffic really goes through it", "options": [
		option("routeSeverity", "No route sends traffic to it", "severity", WARNING),
	]},
	"cloud_redundancy": {"label": "Azure: survives a failure", "options": []},
	"cloud_logging": {"label": "Azure: logs are kept", "options": []},
	"cloud_protection": {"label": "Azure: protection turned on", "options": []},
}

WHY = {
	"net_version": "The approved version is the one somebody tested. Anything older is a guess, and network gear runs for years without anyone looking.",
	"net_cves": "Firewalls and VPN gateways are what attackers try first: they face the internet and nobody runs an antivirus on them.",
	"net_clock": "When something happens, you line up the logs of ten devices. If one clock is off, the story doesn't add up.",
	"net_logging": "The first thing an intruder does is clear the local log. A copy on another server is the one they can't reach.",
	"net_access": "Telnet and plain HTTP send the admin password in readable text. Anyone on the path just reads along.",
	"net_signin": "Local accounts stay behind when people leave. With central sign-in you close one account, and every device is closed.",
	"net_saved": "It works now. After the next power cut it comes back with last year's configuration, at three in the morning.",
	"net_health": "A second power supply is only a second one while both work. The first failure is silent. The second one isn't.",
	"net_peer": "People trust the standby because it's there. Nobody notices that it broke in March until the main one fails.",
	"net_ports": "A backup link that's down looks just like one that works, until you need it.",
	"cloud_state": "A stopped appliance in the cloud makes no sound. Traffic just stops, or finds another way around.",
	"cloud_exposure": "A login page on the internet gets its first password guess within minutes.",
	"cloud_forwarding": "A firewall protects what passes through it. Without the routes, traffic takes the short way around.",
	"cloud_redundancy": "One machine in one building is one failure away from an outage, also when the building belongs to Microsoft.",
	"cloud_logging": "Azure keeps no traffic logs unless you say where to put them. You find that out on the day you need them.",
	"cloud_protection": "Bought and set up isn't the same as switched on. A web application firewall that only watches lets everything in.",
}

GUIDE = ("Hardening guide for network devices (NSA)", "https://media.defense.gov/2022/Jun/15/2003018261/-1/-1/0/CTR_NSA_NETWORK_INFRASTRUCTURE_SECURITY_GUIDE_20220615.PDF")
OPEN_DOORS = ("Why management pages don't belong on the internet (CISA)", "https://www.cisa.gov/news-events/directives/binding-operational-directive-23-02")
READER = ("Azure roles", "https://learn.microsoft.com/azure/role-based-access-control/built-in-roles")
LEARN = "https://learn.microsoft.com/azure/"
# what an admin types on each make. <server> and the like are for the person to fill in
CONFIGURE = {
	"cisco-ios": "configure terminal", "cisco-nxos": "configure terminal", "cisco-xr": "configure terminal, and commit at the end", "cisco-asa": "configure terminal", "juniper-junos": "configure, and commit at the end", "arista-eos": "configure terminal",
	"aruba-cx": "configure terminal", "aruba-aos": "configure terminal",
}
DO = {
	"clock": {
		"cisco-ios": ["ntp server <server>"], "cisco-nxos": ["ntp server <server> use-vrf management"], "cisco-xr": ["ntp server <server>"], "cisco-asa": ["ntp server <server>"], "juniper-junos": ["set system ntp server <server>"], "arista-eos": ["ntp server <server>"],
		"paloalto-panos": ["Device, Setup, Services, NTP: fill in two servers, then Commit."], "fortinet-fortios": ["System, Settings, System Time: choose NTP and your servers."], "aruba-cx": ["ntp server <server>", "ntp enable"], "aruba-aos": ["timesync ntp", "ntp server <server>", "ntp enable"],
		"checkpoint-gaia": ["set ntp server primary <server> version 4", "set ntp active on", "save config"], "f5-bigip": ["tmsh modify sys ntp servers add { <server> }", "tmsh save sys config"],
	},
	"logging": {
		"cisco-ios": ["logging host <server>", "logging trap informational"], "cisco-nxos": ["logging server <server> 6 use-vrf management"], "cisco-xr": ["logging <server> vrf default severity info"], "cisco-asa": ["logging enable", "logging trap informational", "logging host <interface> <server>"],
		"juniper-junos": ["set system syslog host <server> any info"], "arista-eos": ["logging host <server>"], "paloalto-panos": ["Device, Server Profiles, Syslog: add the server.", "Device, Log Settings: send System and Configuration logs to it, then Commit."],
		"fortinet-fortios": ["Log & Report, Log Settings: turn on syslog or FortiAnalyzer and fill in the address."], "aruba-cx": ["logging <server>"], "aruba-aos": ["logging <server>"], "checkpoint-gaia": ["add syslog log-remote-address <server> level info", "save config"],
		"f5-bigip": ["tmsh modify sys syslog remote-servers add { central { host <server> } }", "tmsh save sys config"], "cisco-meraki": ["Dashboard: Network-wide, General, Reporting: add a syslog server."],
	},
	"telnet": {
		"cisco-ios": ["line vty 0 15", "transport input ssh"], "cisco-nxos": ["no feature telnet"], "cisco-xr": ["no telnet vrf default ipv4 server"], "cisco-asa": ["show running-config telnet   lists the lines. Put no in front of each one."], "juniper-junos": ["delete system services telnet"],
		"arista-eos": ["management telnet", "shutdown"], "paloalto-panos": ["Device, Setup, Interfaces, Management: untick Telnet. Do the same under Network, Interface Mgmt, then Commit."], "fortinet-fortios": ["Network, Interfaces: untick TELNET under Administrative Access on every interface."],
		"aruba-cx": ["no telnet server vrf mgmt"], "aruba-aos": ["no telnet-server"], "checkpoint-gaia": ["set net-access telnet off", "save config"],
	},
	"http": {
		"cisco-ios": ["no ip http server"], "cisco-nxos": ["no nxapi http"], "cisco-xr": ["no http server"], "juniper-junos": ["delete system services web-management http"], "arista-eos": ["management api http-commands", "no protocol http"],
		"paloalto-panos": ["Device, Setup, Interfaces, Management: untick HTTP. Do the same under Network, Interface Mgmt, then Commit."], "fortinet-fortios": ["Network, Interfaces: untick HTTP under Administrative Access on every interface."], "aruba-aos": ["web-management ssl", "no web-management plaintext"],
	},
	"snmp": {
		"cisco-ios": ["no snmp-server community <name>"], "cisco-nxos": ["no snmp-server community <name>"], "cisco-xr": ["no snmp-server community <name>"], "cisco-asa": ["no snmp-server community", "Take away the snmp-server host lines that name a community as well."], "juniper-junos": ["delete snmp community <name>"], "arista-eos": ["no snmp-server community <name>"],
		"paloalto-panos": ["Device, Setup, Operations, SNMP Setup: choose V3, then Commit."], "fortinet-fortios": ["System, SNMP: remove the v1/v2c communities."], "aruba-cx": ["no snmp-server community <name>"], "aruba-aos": ["no snmp-server community <name>"], "checkpoint-gaia": ["delete snmp community <name>", "save config"],
		"f5-bigip": ["tmsh modify sys snmp communities delete { <name> }", "tmsh save sys config"], "cisco-meraki": ["Dashboard: Network-wide, General, Reporting: set SNMP access to V3 or Disabled."],
	},
	"signin": {
		"cisco-ios": ["aaa new-model", "tacacs server central", "aaa authentication login default group tacacs+ local"], "cisco-nxos": ["feature tacacs+", "tacacs-server host <server> key <key>", "aaa authentication login default group <group>"], "cisco-xr": ["tacacs-server host <server>", "aaa authentication login default group tacacs+ local"],
		"cisco-asa": ["aaa-server CENTRAL protocol tacacs+", "aaa authentication ssh console CENTRAL LOCAL"], "juniper-junos": ["set system tacplus-server <server> secret <key>", "set system authentication-order [ tacplus password ]"], "arista-eos": ["tacacs-server host <server> key <key>", "aaa authentication login default group tacacs+ local"],
		"paloalto-panos": ["Device, Server Profiles and Device, Authentication Profile: add your server.", "Device, Setup, Management, Authentication Settings: choose that profile, then Commit."], "fortinet-fortios": ["User & Authentication: add your RADIUS, TACACS+ or LDAP server.", "System, Administrators: add an administrator that matches a remote server group."],
		"aruba-cx": ["tacacs-server host <server> key plaintext <key>", "aaa authentication login default group tacacs local"], "aruba-aos": ["tacacs-server host <server> key <key>", "aaa authentication ssh login tacacs local"], "checkpoint-gaia": ["add aaa tacacs-servers priority 1 server <server> key <key> timeout 5", "set aaa tacacs-servers state on", "save config"],
		"f5-bigip": ["System, Users, Authentication: change the user directory from Local to your server."], "cisco-meraki": ["Dashboard: Organization, Settings, Authentication: turn on SAML single sign-on."],
	},
	"saved": {
		"cisco-ios": ["write memory"], "cisco-nxos": ["copy running-config startup-config"], "cisco-asa": ["write memory"], "arista-eos": ["copy running-config startup-config"], "paloalto-panos": ["Commit, or Config, Revert Changes if nobody wants them."], "aruba-cx": ["write memory"], "aruba-aos": ["write memory"],
		"checkpoint-gaia": ["save config"], "f5-bigip": ["tmsh save sys config"],
	},
	"health": {
		"cisco-ios": ["show environment all", "show processes cpu sorted"], "cisco-nxos": ["show environment", "show processes cpu sort"], "cisco-xr": ["show environment all", "show processes cpu"], "cisco-asa": ["show environment", "show cpu usage"], "juniper-junos": ["show chassis alarms", "show chassis environment", "show system processes extensive"],
		"arista-eos": ["show system environment all", "show processes top once"], "paloalto-panos": ["show system environmentals", "show system resources"], "fortinet-fortios": ["execute sensor list", "get system performance top"], "aruba-cx": ["show environment", "show system resource-utilization"], "aruba-aos": ["show system power-supply", "show system fans"],
		"checkpoint-gaia": ["show sysenv all"], "f5-bigip": ["tmsh show sys hardware", "tmsh show sys performance"],
	},
	"peer": {
		"cisco-ios": ["show redundancy states"], "cisco-nxos": ["show vpc brief", "show vpc consistency-parameters global"], "cisco-xr": ["show redundancy summary"], "cisco-asa": ["show failover", "show failover history"], "juniper-junos": ["show chassis cluster status", "show chassis cluster interfaces"], "arista-eos": ["show mlag detail"],
		"paloalto-panos": ["show high-availability all"], "fortinet-fortios": ["get system ha status", "diagnose sys ha checksum cluster"], "aruba-cx": ["show vsx status"], "checkpoint-gaia": ["show cluster state"], "f5-bigip": ["tmsh show cm sync-status", "tmsh show cm failover-status"],
	},
}


def typed(topic, kind):
	"""One step with what to type on this make, or nothing when we don't know."""
	lines = DO[topic].get(kind)
	if not lines:
		return []
	if lines[0][0].isupper():
		return list(lines)
	changes = topic not in ("health", "peer", "saved") and kind in CONFIGURE
	return ["Sign in and type %s." % CONFIGURE[kind] if changes else "Sign in to the device."] + [line if line[0].isupper() else "Type: %s" % line for line in lines]


def cantTell(system, error):
	"""Steps when the device didn't say."""
	return [
		"Check that the account may look at everything: read-only is fine, but it has to see the whole configuration.",
		"Reached over SNMP only? That tells little. Add SSH or the API for this device.",
		"If this make can't answer at all, check it by hand. Then name the make under Edit gates, this gate, Makes to leave out: %s" % (system.kind or "other"), fixes.AGAIN,
	], []


def asked(topic):
	"""Turns check(answer, system, info, options, found) into a gate check that asks for a topic first."""
	def around(check):
		def run(system, info, gate, answers, found):
			o = gate["options"]
			if skipped(system, o, found):
				return
			try:
				answer = system.topic(topic)
			except CantTell as error:
				found.fail(str(error), fix=cantTell(system, error))
				return
			check(answer, system, info, o, found)
		return run
	return around


def skipped(system, o, found):
	"""Whether this gate leaves out the device. The reason goes on the report."""
	if not system.device:
		found.skip("The device itself wasn't asked, only Azure.")
		return True
	if system.kind in {line.lower() for line in o.get("skipOn", [])}:
		found.skip("Left out for %s in the settings." % platforms.KINDS[system.kind]["label"])
		return True
	only = [line.lower() for line in o.get("onlyOn", [])]
	if set(only) - set(platforms.KINDS):
		found.fail("This gate names a make the tool doesn't know: %s." % some(sorted(set(only) - set(platforms.KINDS))), fix=(["Open Edit gates and use one of these: %s." % ", ".join(platforms.KINDS), fixes.AGAIN], []))
		return True
	if only and system.kind not in only:
		found.skip("This gate is for other makes.")
		return True
	return False


# ------------------------------------------------------------ version and CVEs
def advice(system):
	page = platforms.KINDS[system.kind]["advice"]
	return [("Security advice from the maker", page)] if page else []


def train(version):
	return tuple(re.findall(r"\d+", version)[:2])


def checkVersion(answer, system, info, o, found):
	version, name = answer["version"], answer["name"]
	lines = [line.split() for line in o["minVersions"]]
	broken = [" ".join(line) for line in lines if len(line) != 2 or line[0].lower() not in platforms.KINDS or not re.search(r"\d", line[1])]
	if broken:
		found.fail("The list of approved versions has a line that can't be read: %s." % some(broken), fix=(["Open Edit gates, choose this gate and write each line as a make and a version, such as cisco-ios 17.9.5.", "The makes are: %s." % ", ".join(platforms.KINDS), fixes.AGAIN], []))
		return
	wanted = [line[1] for line in lines if line[0].lower() == system.kind]
	if not wanted:
		found.fail("It runs %s %s, and no approved version is listed for this make." % (name, version), fix=(["Ask the network team which version they've tested and approved for this make.", "Open Edit gates, choose this gate and add a line: %s <version>" % system.kind, fixes.AGAIN], advice(system)))
		return
	# with several release trains in use, each line speaks for its own
	near = [item for item in wanted if train(item) == train(version)]
	lowest = max(near or wanted, key=software.versionKey)
	if software.compare(version, lowest) < 0:
		found.fail("It runs %s %s. The lowest approved version is %s." % (name, version, lowest), fix=([
			"Read the release notes of %s and check that it runs on this model." % lowest, "Save the configuration and a copy of it somewhere else first.", "Plan a maintenance window: the device restarts. Has it got a partner? Update the standby first.", "Install the version (admin), then check that everything came back.", fixes.AGAIN], advice(system)))
	found.good = "%s %s, at or above the approved %s." % (name, version, lowest)


def checkCves(system, info, gate, answers, found, path):
	o = gate["options"]
	if skipped(system, o, found):
		return
	try:
		me = system.topic("identity")
		feed = cve_feed.info(path)
	except CantTell as error:
		found.fail(str(error), fix=cantTell(system, error))
		return
	except cve_feed.FeedError as error:
		found.fail(str(error), fix=fixes.FEED_STEPS)
		return
	if not feed["network"]:
		found.fail("The CVE list on this computer was made before the tool knew network devices, so it says nothing about them.", fix=fixes.FEED_STEPS)
		return
	age = system.now() - feed["date"]
	if age > timedelta(days=o["maxAgeDays"]):
		found.fail("The CVE list is %d days old and the limit is %d, so newer CVEs would be missed." % (age.days, o["maxAgeDays"]), fix=fixes.FEED_STEPS)
	if not re.search(r"\d", me["version"]):
		found.fail("The software version couldn't be read, so it can't be compared with the CVE list.", fix=cantTell(system, None))
		return
	version = platforms.listed(me["version"], me["name"])
	result = software.scanNetwork(path, me["name"], version, me["model"])
	if result is None:
		found.fail("%s isn't in the CVE list, so nothing is known about its CVEs." % me["name"], fix=(["Look up version %s on the maker's security page." % me["version"], "Checked it by hand? Name this make under Edit gates, this gate, Makes to leave out: %s" % system.kind, fixes.AGAIN], advice(system)))
		return
	sure, unsure = result
	accepted = software.acceptedCves(o["accepted"])
	used = sorted(set(accepted) & (set(sure) | set(unsure)))
	counts = lambda cves: sorted((cve for cve in cves.values() if cve["id"] not in accepted and cve["score"] >= o["minScore"]), key=lambda cve: (cve["exploited"], cve["score"], cve["id"]), reverse=True)
	row = lambda cve: "%s, score %.1f%s" % (cve["id"], cve["score"], ", exploited" if cve["exploited"] else "")
	bad, maybe = counts(sure), counts(unsure)
	recent = [cve for cve in maybe if cve["exploited"] or int(cve["id"].split("-")[1]) >= system.now().year - RECENT_YEARS]
	if bad:
		exploited = sum(cve["exploited"] for cve in bad)
		fixed = max((cve["fixed"] for cve in bad if cve["fixed"]), key=software.versionKey, default="")
		steps = ["Start today. Attackers are already using at least one of these."] if exploited else []
		steps.append("Look up version %s on the maker's security page: it names the first version with all of these fixed." % me["version"] if not fixed or any(not cve["fixed"] for cve in bad) else "Update to %s or later. Your own release train may have an earlier fix: the maker's page says." % fixed)
		steps += ["Can't update today? The advisory often names a setting that closes the hole until then.", "Save the configuration, plan a maintenance window and update (admin). Has it got a partner? Update the standby first."]
		found.fail("%s %s has %s. The worst scores %.1f of 10%s." % (me["name"], me["version"], plural(len(bad), "known CVE"), max(cve["score"] for cve in bad), ", and %d %s known to be used by attackers" % (exploited, "is" if exploited == 1 else "are") if exploited else ""), [row(cve) for cve in bad], (steps + [fixes.AGAIN], advice(system) + fixes.cveLinks(bad, "")))
	if recent:
		found.add(o["openSeverity"], "%s may apply: %s limited to some models, modules or settings, or the record names no version." % (plural(len(recent), "more CVE"), "it's" if len(recent) == 1 else "they're"), [row(cve) for cve in recent], ([
			"Open each one and compare the model and the settings it names with this device.", "It doesn't apply? Add the CVE number and the reason under Edit gates, this gate, Accepted CVEs.", fixes.AGAIN], advice(system) + fixes.cveLinks(recent, "")))
	if len(maybe) > len(recent):
		found.note("%s from earlier years may apply too, but can't be told from the record." % plural(len(maybe) - len(recent), "CVE"))
	if used:
		found.add(WARNING, "%s accepted in the settings." % plural(len(used), "CVE"), ["%s: %s" % (name, accepted[name]) for name in used], (["Check from time to time whether the reasons still hold. Remove a CVE from the list once it's fixed."], [(name, fixes.NVD + name) for name in used[:fixes.MAX_LINKS]]))
	found.good = "%s %s compared with the CVE list of %s, nothing open." % (me["name"], me["version"], feed["date"].date().isoformat())


# ------------------------------------------------------------ settings of the device
@asked("clock")
def checkClock(answer, system, info, o, found):
	good, words = answer
	if not good:
		found.fail("The clock isn't in sync: %s." % words, fix=(["Pick your organization's time servers. Two is good, four is better."] + typed("clock", system.kind) + ["Give it ten minutes to settle. A firewall in between has to let UDP port 123 through.", fixes.AGAIN], [GUIDE]))
	found.good = "In sync: %s." % words


@asked("logging")
def checkLogging(answer, system, info, o, found):
	steps = ["Ask the people who read the logs for the address of their server."] + typed("logging", system.kind) + ["Check on the server that something arrives. Sent isn't the same as received.", fixes.AGAIN]
	missing = [server for server in o["servers"] if server.lower() not in {str(item).lower() for item in answer}]
	if not answer:
		found.fail("Its logs stay on the device. No log server is set.", fix=(steps, [GUIDE]))
	elif missing:
		found.fail("Its logs don't go to %s." % some(missing), ["It sends them to: %s" % some(answer)], (steps, [GUIDE]))
	found.good = "Logs go to %s." % some(answer)


@asked("access")
def checkAccess(answer, system, info, o, found):
	telnet, http, names = answer["telnet"], answer["http"], [str(name) for name in answer["snmp"] or []]
	keep = "Keep this session open until a second one works, so you can't lock yourself out."
	reached = system.portAnswers(23) if o["probe"] else None
	if telnet or reached:
		found.fail("Telnet is on." if telnet else "Telnet isn't in its settings, but port 23 answers from here.", fix=(["Check that you can sign in with SSH first."] + typed("telnet", system.kind) + [keep, fixes.AGAIN], [GUIDE, OPEN_DOORS]))
	elif telnet is None:
		found.fail("It doesn't say which ways in its command line has, so telnet may be on.", fix=(["Say it outright, so nobody has to guess."] + typed("telnet", system.kind) + [keep, fixes.AGAIN], [GUIDE]))
	if http:
		found.fail("Its admin page or API answers without encryption (HTTP).", fix=(typed("http", system.kind) + ["Use HTTPS from now on.", fixes.AGAIN], [GUIDE]))
	elif http is None:
		found.fail("It doesn't say whether its admin page answers without encryption.", fix=cantTell(system, None))
	if answer["snmp"] is None:
		found.fail("It doesn't say how SNMP is set up.", fix=cantTell(system, None))
	known = sorted({name.lower() for name in names} & platforms.DEFAULT_COMMUNITIES)
	better = ["Set up SNMPv3 with a password and encryption on your monitoring server and here, and see that it works."] + typed("snmp", system.kind) + [fixes.AGAIN]
	if known:
		found.fail("SNMP uses a name that everybody tries first: %s. It works like a password." % some(known), fix=(better, [GUIDE]))
	# the names work like passwords, so they never go on a report
	if len(names) > len(known):
		found.add(o["communitySeverity"], "SNMP v1 or v2c is on (%s). It sends its password in readable text." % plural(len(names) - len(known), "community name"), fix=(better, [GUIDE]))
	found.good = "No telnet, no plain HTTP, no SNMP v1 or v2c."


@asked("signin")
def checkSignin(answer, system, info, o, found):
	if not answer:
		found.fail("People sign in with accounts that only exist on this device.", fix=(["Ask who runs your central sign-in (TACACS+, RADIUS or LDAP) and get this device added there."] + typed("signin", system.kind) + ["Keep one local account for emergencies, with a long password in a safe place.", "Keep this session open until the central sign-in works in a second one.", fixes.AGAIN], [GUIDE]))
	found.good = "Central sign-in is on: %s." % some(answer)


@asked("saved")
def checkSaved(answer, system, info, o, found):
	if answer is False:
		found.fail("It has changes that aren't saved. They're gone after a restart.", fix=(["Ask who made the last change and whether it should stay."] + typed("saved", system.kind) + [fixes.AGAIN], []))
	found.good = "This make saves every change by itself." if answer is None else "The running configuration is saved."


@asked("health")
def checkHealth(answer, system, info, o, found):
	look = typed("health", system.kind)
	if answer["problems"]:
		found.fail("The device reports %s." % plural(len(answer["problems"]), "problem"), answer["problems"], (["Look at the details."] + look + ["A power supply? Check the cable and the outlet first. That's it more often than you'd think.", "A part that's really broken: open a case with the maker while the other one still runs.", fixes.AGAIN], []))
	elif not answer["seen"]:
		found.fail("The device didn't show the state of its power supplies, fans or sensors.", fix=cantTell(system, None))
	over = ["%s: %.0f percent, the limit is %d" % (name, answer[key], o[limit]) for name, key, limit in (("Processor", "cpu", "maxCpu"), ("Memory", "memory", "maxMemory")) if answer[key] is not None and answer[key] > o[limit]]
	if over:
		found.add(o["loadSeverity"], "It's working too hard.", over, (["Look at what's using it."] + look + ["Has it been like this for days? Compare the traffic with what this model is made for.", fixes.AGAIN], []))
	load = ["%s %.0f percent" % (name, answer[key]) for name, key in (("processor", "cpu"), ("memory", "memory")) if answer[key] is not None]
	found.good = "No alarms%s." % (", " + ", ".join(load) if load else "")


@asked("peer")
def checkPeer(answer, system, info, o, found):
	if answer["configured"] and not answer["ok"]:
		found.fail("It has a partner, but that one couldn't take over now: %s." % answer["text"], fix=(["Look at both devices, not just this one."] + typed("peer", system.kind) + ["Check the cable between the two and that both run the same version.", "Don't restart anything while only one of them works.", fixes.AGAIN], []))
	elif not answer["configured"] and o["needed"]:
		found.fail("It has no failover partner: %s." % answer["text"], fix=(["Set up a second device as its partner, the way the maker describes.", "One is enough here? Turn off \"Every device has to have a partner\" under Edit gates, this gate.", fixes.AGAIN], []))
	elif not answer["configured"]:
		found.note("No partner: %s. When this one fails, nothing takes over." % answer["text"])
	found.good = "The partner is ready: %s." % answer["text"] if answer["configured"] else "No partner is set up, and none is asked for."


def samePort(wanted, name):
	"""Gi1/0/1 and GigabitEthernet1/0/1 are the same port."""
	a, b = (re.fullmatch(r"([a-z-]*)(.*)", text.lower().replace(" ", "")).groups() for text in (wanted, name))
	return a[1] == b[1] and bool(a[0]) == bool(b[0]) and (a[0].startswith(b[0]) or b[0].startswith(a[0]))


@asked("ports")
def checkPorts(answer, system, info, o, found):
	if not o["ports"]:
		found.fail("This gate names no ports, so it can't be checked.", fix=(["Open Edit gates, choose this gate and write down the ports that have to be up.", fixes.AGAIN], []))
		return
	down, missing = [], []
	for port in o["ports"]:
		there = [answer[port]] if port in answer else [up for name, up in answer.items() if samePort(port, name)]
		if not there:
			missing.append(port)
		elif not all(there):
			down.append(port)
	if down:
		found.fail("%s down: %s." % (plural(len(down), "port") + (" is" if len(down) == 1 else " are"), some(down)), fix=(["Check the cable and the light at both ends.", "Check that nobody turned the port off on purpose (shutdown).", fixes.AGAIN], []))
	if missing:
		found.fail("The device has no port called %s." % some(missing), ["It has: %s" % some(answer, 12)], (["Write the names the way the device shows them, under Edit gates, this gate.", fixes.AGAIN], []))
	found.good = "%s up: %s." % (plural(len(o["ports"]), "port"), some(o["ports"]))


# ------------------------------------------------------------ your own checks
def checkCommand(system, info, gate, answers, found):
	o = gate["options"]
	if skipped(system, o, found):
		return
	if not o["mustContain"] and not o["mustNotContain"]:
		found.fail("This gate doesn't say what to look for in the answer.", fix=(["Open Edit gates, choose this gate and fill in what the answer has to contain, or must not contain.", fixes.AGAIN], []))
		return
	try:
		text = system.show(o["command"])
	except CantTell as error:
		found.fail(str(error), fix=(["Try the command on the device with the same account.", "Open Edit gates and correct it for this gate, or name the makes it's for.", fixes.AGAIN], []))
		return
	low = text.lower()
	missing, extra = [line for line in o["mustContain"] if line.lower() not in low], [line for line in o["mustNotContain"] if line.lower() in low]
	steps = (["Sign in and type: %s" % o["command"], "Change the setting it's about, save the configuration, and look again.", fixes.AGAIN], [])
	if missing:
		found.fail("The answer to \"%s\" doesn't contain: %s." % (o["command"], some(missing)), fix=steps)
	if extra:
		found.fail("The answer to \"%s\" contains: %s." % (o["command"], some(extra)), fix=steps)
	found.good = "\"%s\" answers as it should." % o["command"]


def checkOid(system, info, gate, answers, found):
	o = gate["options"]
	if skipped(system, o, found):
		return
	settings = ["Open Edit gates and check the OID and the value for this gate.", fixes.AGAIN], []
	if not re.fullmatch(r"\.?\d+(\.\d+)+", o["oid"]):
		found.fail("%s isn't an OID in numbers." % o["oid"][:80], fix=settings)
		return
	try:
		value = system.snmpValue(o["oid"].lstrip("."))
	except CantTell as error:
		found.fail(str(error), fix=(["Add snmp to the ways this device is reached.", fixes.AGAIN], []))
		return
	if value in (None, ""):
		found.fail("The device has no value at %s." % o["oid"], fix=settings)
		return
	value = str(value)
	try:
		good = {
			"equal to": lambda: value.strip().lower() == o["expected"].lower(), "containing": lambda: o["expected"].lower() in value.lower(),
			"at least": lambda: float(value) >= float(o["expected"]), "at most": lambda: float(value) <= float(o["expected"]),
		}[o["compare"]]()
	except ValueError:
		found.fail("\"%s\" and \"%s\" can't be compared as numbers." % (value[:80], o["expected"]), fix=settings)
		return
	if not good:
		found.fail("The value is \"%s\" and has to be %s \"%s\"." % (value[:80], o["compare"], o["expected"]), fix=(["Find out what this value stands for: the maker's MIB says.", "Put it right on the device.", fixes.AGAIN], []))
	found.good = "The value is \"%s\"." % value[:80]


# ------------------------------------------------------------ Azure
def cloud(ask, only=None):
	"""Turns check(answer, system, options, found) into a gate check. `ask(cloud, options)` gets the answer from Azure, `only` says for which kind of resource it is."""
	def around(check):
		def run(system, info, gate, answers, found):
			box = system.cloud
			if box is None:
				found.skip("This isn't checked in Azure: no Azure resource was given for it.")
				return
			if only is not None and box.machine != only:
				found.skip("Azure takes care of this for %s." % box.label if only else "This is about Azure's own services. The gates for the device cover it.")
				return
			try:
				answer = ask(box, gate["options"])
			except CantTell as error:
				found.fail(str(error), fix=(["Give the account the Reader role on the subscription, so it sees the networks and routes too. Reader can't change anything.", fixes.AGAIN], [READER]))
				return
			check(answer, system, gate["options"], found)
		return run
	return around


@cloud(lambda box, o: box.state())
def checkCloudState(answer, system, o, found):
	bad, good = answer
	box = system.cloud
	if bad:
		found.fail("Azure says something is wrong.", bad, (["Open %s in the Azure portal and look at Overview and Activity log. The log says who stopped or changed it." % box.name, "Stopped? Start it. Setup failed? The activity log has the reason.", "A connection that's down: check the shared key and the settings on the other side.", fixes.AGAIN],
			[("When a VPN connection fails", LEARN + "vpn-gateway/vpn-gateway-troubleshoot-site-to-site-cannot-connect")] if box.type.endswith("virtualnetworkgateways") else []))
	try:
		state, reason = box.health()
	except CantTell as error:
		state, reason = "Unknown", str(error)
	page = [("What Resource Health tells you", LEARN + "service-health/resource-health-overview")]
	if state in ("Unavailable", "Degraded"):
		found.fail("Azure Resource Health says: %s. %s" % (state.lower(), reason), fix=(["Open %s in the Azure portal, then Help, Resource health." % box.name, "It says whether the cause is on Microsoft's side or on yours, and what to do.", fixes.AGAIN], page))
	elif state != "Available" and not box.machine:
		found.add(WARNING, "Azure Resource Health doesn't know how it's doing.", [reason] if reason else [], (["Open %s in the Azure portal, then Help, Resource health." % box.name, fixes.AGAIN], page))
	elif state != "Available":
		found.note("Azure Resource Health doesn't know how it's doing. %s" % reason)
	if box.machine and not system.device:
		found.add(o["azureOnlySeverity"], "Only Azure was asked. What runs inside the appliance wasn't checked: its version, CVEs, logs and ways in.", fix=(["Add host and kind for this appliance in the list of devices, or fill them in when you connect.", fixes.AGAIN], []))
	found.good = "Healthy: %s." % ", ".join(good)


def portList(lines):
	"""{port: the name for it}"""
	found = {}
	for line in lines:
		number, _, name = line.partition(" ")
		if not number.isdigit() or not 0 < int(number) < 65536:
			raise CantTell("\"%s\" in this gate's list of ports isn't a port number." % line[:60])
		found[int(number)] = name.strip()
	if not found:
		raise CantTell("This gate names no ports, so it can't be checked.")
	return found


@cloud(lambda box, o: box.exposed(portList(o["ports"]), {line.lower() for line in o["ignoreNics"]}), only=True)
def checkExposure(answer, system, o, found):
	open, skipped = answer
	if open:
		found.fail("The whole internet can reach ways to sign in to it.", open, ([
			"Don't lock yourself out: check first that you can reach it another way, over the VPN or Azure Bastion.",
			"In the Azure portal, open the network security group and change the source of that rule from Any or Internet to your own admin addresses.",
			"Is that port there for visitors, like 443 for a published site? Then name the network card under Edit gates, this gate, Network cards that serve the public.", fixes.AGAIN],
			[("Network security groups", LEARN + "virtual-network/network-security-groups-overview"), ("Azure Bastion", LEARN + "bastion/bastion-overview"), OPEN_DOORS]))
	if skipped:
		found.note("Left out in the settings: %s." % some(skipped))
	found.good = "No management port is open to the internet."


@cloud(lambda box, o: box.forwarding(), only=True)
def checkForwarding(answer, system, o, found):
	cards, tables = answer
	pages = [("IP forwarding on a network card", LEARN + "virtual-network/virtual-network-network-interface"), ("Your own routes in Azure", LEARN + "virtual-network/virtual-networks-udr-overview")]
	if not cards:
		found.fail("IP forwarding is off on every network card, so Azure drops all traffic that's only passing through.", fix=(["In the Azure portal, open the network card that carries the traffic, then IP configurations.", "Turn on Enable IP forwarding. No restart needed.", fixes.AGAIN], pages))
	elif not tables:
		found.add(o["routeSeverity"], "No route table this account can see sends traffic to it.", fix=(["Look at the route table of the networks behind it: 0.0.0.0/0 should have this appliance, or its load balancer, as the next hop.", "Routes come from Azure Route Server or another subscription? Then set this to a note under Edit gates, this gate.", fixes.AGAIN], pages))
	found.good = "Forwarding is on (%s) and routes lead to it (%s)." % (some(cards, 3), some(tables, 3))


@cloud(lambda box, o: box.redundancy())
def checkRedundancy(answer, system, o, found):
	good, words = answer
	if not good:
		found.fail("One failure can take it down: %s." % words, fix=(["An appliance: set up a second one in another zone, with a load balancer in front, the way the maker describes for Azure.", "An Azure service: pick more than one availability zone. Some only take that when they're created, so plan it as a move.", "Some regions have no zones. Then an availability set is the best there is.", fixes.AGAIN],
			[("Two appliances in Azure", LEARN + "architecture/networking/guide/network-virtual-appliance-high-availability"), ("Availability zones", LEARN + "reliability/availability-zones-overview")]))
	found.good = "Built for a failure: %s." % words


@cloud(lambda box, o: box.logs(), only=False)
def checkCloudLogging(answer, system, o, found):
	if not answer:
		found.fail("Its logs aren't sent anywhere.", fix=(["Open %s in the Azure portal, then Monitoring, Diagnostic settings, Add diagnostic setting." % system.cloud.name, "Tick the logs (allLogs is a good start) and send them to your Log Analytics workspace or event hub.", fixes.AGAIN], [("Diagnostic settings", LEARN + "azure-monitor/essentials/diagnostic-settings")]))
	found.good = "Logs are sent by: %s." % some(answer)


@cloud(lambda box, o: box.protection(), only=False)
def checkProtection(answer, system, o, found):
	weak, good = answer
	box = system.cloud
	if weak:
		steps, page = {
			"microsoft.network/azurefirewalls": (["Open its firewall policy in the Azure portal, then Threat intelligence.", "Choose Alert only for a week, read what it finds, then switch to Alert and deny."], ("Threat intelligence in Azure Firewall", LEARN + "firewall/threat-intel")),
			"microsoft.network/applicationgateways": (["Open its WAF policy in the Azure portal. It has to be enabled and in Prevention mode.", "Read the detection log first and add exclusions for what's blocked by mistake.", "It has no WAF at all? The gateway needs the WAF v2 tier for it."], ("Web application firewall", LEARN + "web-application-firewall/ag/ag-overview")),
		}.get(box.type, (["Plan a move to a current gateway size, such as VpnGw1AZ. A Basic gateway can't be changed into one, it has to be made again."], ("Gateway sizes", LEARN + "vpn-gateway/vpn-gateway-about-vpn-gateway-settings")))
		found.fail(" ".join(weak), fix=(steps + [fixes.AGAIN], [page]))
	found.good = good


CHECKS = {
	"net_version": asked("identity")(checkVersion), "net_clock": checkClock, "net_logging": checkLogging, "net_access": checkAccess, "net_signin": checkSignin, "net_saved": checkSaved, "net_health": checkHealth, "net_peer": checkPeer, "net_ports": checkPorts,
	"net_command": checkCommand, "net_oid": checkOid, "cloud_state": checkCloudState, "cloud_exposure": checkExposure, "cloud_forwarding": checkForwarding, "cloud_redundancy": checkRedundancy, "cloud_logging": checkCloudLogging, "cloud_protection": checkProtection,
}
