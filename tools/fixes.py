#!/usr/bin/env python3
# fixes: the plain-language steps and links shown when a gate fails. Text only, no checks.
"""Each function returns (steps, links). Steps are short sentences in order, links are (label, address) pairs."""

import re

ADMIN = "Steps marked (admin) need admin rights on Windows or sudo on Linux. Don't have them? Hand this list to someone who does."
NVD = "https://nvd.nist.gov/vuln/detail/"
EXPLOITED = ("CISA list of exploited CVEs", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
AGAIN = "Run the checks again to prove it worked."
MAX_LINKS = 6


def cleanLinks(links):
	"""Only web addresses, each once."""
	seen, kept = set(), []
	for label, address in links:
		if re.fullmatch(r"https?://[^\s<>\"']{3,500}", address) and address not in seen:
			seen.add(address)
			kept.append((label, address))
	return kept


FEED_STEPS = ([
	"Press Update CVE list. It needs to reach nvd.nist.gov and www.cisa.gov, through the proxy if there is one.",
	"No internet here? Update the list on another computer, copy its data/cve.db over and use Load CVE list from file.", AGAIN,
], [("NVD", "https://nvd.nist.gov/vuln/data-feeds")])


def cveSteps(name, version, fixed, after, advice, exploited, isWindows, partly="", newer=""):
	"""`partly` says what an earlier version than `after` already fixes, `newer` is a later version installed beside this one."""
	steps = []
	if exploited:
		steps.append("Start here. Attackers are already using at least one of these, so this one can't wait.")
	if isWindows:
		steps += [
			"Open Settings, then Windows Update, and choose Check for updates. On a managed server, approve the newest cumulative update in your patch tool instead.",
			"Install everything it offers (admin), then restart.",
		]
		if fixed:
			steps.append("Check the build: press Windows+R and run winver. It has to show %s or later." % fixed.split(".", 2)[-1])
		return steps + [AGAIN]
	if newer:
		steps.append("Version %s is already installed next to it. Uninstall the old %s: Settings, Apps, Installed apps (admin). If a program still needs it, update that program first." % (newer, version))
		return steps + [AGAIN]
	if fixed and re.fullmatch(r"\d{4}-\d\d-\d\d", fixed):
		# some records name a day in place of a version
		steps.append("Update %s to a version that came out on %s or later. Version %s is installed now." % (name, fixed, version))
	elif fixed:
		steps.append("Update %s to version %s or later. Version %s is installed now." % (name, fixed, version))
	elif after:
		steps.append("Update %s to a version newer than %s. Version %s is installed now." % (name, after, version))
		if partly:
			steps.append(partly)
	else:
		steps.append("There's no fixed version listed for %s yet. Read the CVE pages below and see what the vendor advises." % name)
	steps.append(advice or "Get the update from the vendor's own site or your software portal, and install it over the current version (admin).")
	steps.append("Nobody using it? Uninstall it: Settings, Apps, Installed apps. The safest program is the one that isn't there.")
	if not fixed and not after:
		steps.append("If it has to stay, get the risk accepted, then add the CVE number and the reason under Edit gates, Known CVEs, Accepted CVEs.")
	return steps + [AGAIN]


def cveLinks(cves, update):
	"""The vendor's download page first, then the worst CVEs with the advisory their record points to."""
	links = [("Download or update page", update)] if update else []
	for cve in cves[:3]:
		links.append((cve["id"], NVD + cve["id"]))
		links += [("Advisory for " + cve["id"], address) for address in cve["links"][:1]]
	if any(cve["exploited"] for cve in cves):
		links.append(EXPLOITED)
	return links


def windowsUpdateSteps(updates):
	links = []
	for title in updates:
		number = re.search(r"\bKB(\d{6,8})\b", title)
		if number and len(links) < MAX_LINKS:
			links.append(("KB%s in the update catalog" % number.group(1), "https://www.catalog.update.microsoft.com/Search.aspx?q=KB" + number.group(1)))
	links.append(("How to install Windows updates", "https://support.microsoft.com/windows/install-windows-updates-3c5ae7fc-9fb6-9af1-1984-b5e0412c556a"))
	steps = [
		"Open Settings, then Windows Update, and choose Check for updates.",
		"Install everything it offers (admin). On a managed system, ask for the updates to be approved in your patch tool.",
		"Restart when it asks, then run the checks again.",
	]
	if any("(hidden on this system)" in title for title in updates):
		steps.insert(1, "An update is hidden on this system, so Windows Update won't offer it. Unhide it, or install it from the update catalog.")
	return steps, links


def searchFailed():
	return [
		"Check that this system has a network connection and can reach its update server (Windows Update or WSUS).",
		"Check that the Windows Update service isn't disabled: run services.msc and look for Windows Update.",
		"Checking this system from another computer? Some systems only answer this on the spot. Run the tool on the system itself.",
		"Open Settings, then Windows Update, and choose Check for updates. Any error code shown there says more.",
		AGAIN,
	], [("Troubleshoot Windows Update", "https://learn.microsoft.com/troubleshoot/windows-client/installing-updates-features-roles/troubleshoot-windows-update-issues")]


UPGRADE = {
	"apt": "sudo apt update && sudo apt full-upgrade", "dnf": "sudo dnf upgrade --refresh", "yum": "sudo yum update", "zypper": "sudo zypper refresh && sudo zypper patch",
}
INSTALL = {"apt": "sudo apt install ./%s.deb", "dnf": "sudo dnf install ./%s.rpm", "yum": "sudo yum install ./%s.rpm", "zypper": "sudo zypper install ./%s.rpm"}
RESTART_CHECK = {"apt": "ls /var/run/reboot-required", "dnf": "sudo dnf needs-restarting -r", "yum": "sudo needs-restarting -r", "zypper": "sudo zypper needs-rebooting"}


def family(info):
	"""What people call it: Debian, Red Hat, Amazon or SUSE. Empty when it's none of them."""
	names = [info.get("id", "")] + info.get("like", [])
	if info.get("id") == "amzn":
		return "Amazon"
	for name, known in (("Debian", ("debian", "ubuntu")), ("Red Hat", ("rhel", "centos", "fedora", "ol", "rocky", "almalinux")), ("SUSE", ("sles", "suse", "opensuse-leap"))):
		if set(names) & set(known):
			return name
	return ""


# the first part of a kind in platforms.KINDS, and what people call that maker
MAKERS = {"cisco": "cisco", "juniper": "juniper", "arista": "arista", "paloalto": "palo alto", "fortinet": "fortinet", "aruba": "aruba", "checkpoint": "check point", "f5": "f5"}


def forThisSystem(lines, info):
	"""The owner's steps that apply here. A line can start with Windows:, Linux:, Debian:, Red Hat:, Amazon: or SUSE:, or with the maker of a network device, to show only there."""
	here = {MAKERS.get(info["id"].split("-")[0], ""), "azure" if info["id"] == "azure" else ""} if info["family"] == "network" else {"windows"} if info["family"] == "windows" else {"linux", family(info).lower()}
	kept = []
	for line in lines:
		mark = re.match(r"(windows|linux|debian|red hat|amazon|suse|%s|azure):\s+" % "|".join(MAKERS.values()), line, re.IGNORECASE)
		if mark is None:
			kept.append(line)
		elif mark.group(1).lower() in here:
			kept.append(line[mark.end():])
	return kept


def upgradeCommand(tool, info):
	# Amazon Linux 2023 and later stay on the release they were built with unless told to look further
	return "sudo dnf upgrade --refresh --releasever=latest" if tool == "dnf" and info["id"] == "amzn" else UPGRADE[tool]
REFRESH = {"apt": "sudo apt update", "dnf": "sudo dnf makecache --refresh", "yum": "sudo yum makecache", "zypper": "sudo zypper refresh"}


def advisoryLink(ident, info):
	"""The page of one advisory, when its number says where it lives."""
	if ident.startswith("RHSA-"):
		return "https://access.redhat.com/errata/" + ident
	if ident.startswith("FEDORA-"):
		return "https://bodhi.fedoraproject.org/updates/" + ident
	if ident.startswith("RLSA-"):
		return "https://errata.rockylinux.org/" + ident
	if ident.startswith("ALSA-"):
		return "https://errata.almalinux.org/%s/%s.html" % (info["version"].split(".")[0], ident.replace(":", "-"))
	if ident.startswith("ELSA-"):
		return "https://linux.oracle.com/errata/%s.html" % ident
	if ident.startswith("ALAS"):
		return "https://alas.aws.amazon.com/"
	return "https://www.suse.com/support/update/" if ident.startswith("SUSE-") else ""


def linuxUpdateSteps(tool, info, packages=(), advisories=()):
	links = [(ident, advisoryLink(ident, info)) for ident in list(dict.fromkeys(advisories))[:MAX_LINKS]]
	page = {"ubuntu": "https://ubuntu.com/security/cves?package=%s", "debian": "https://security-tracker.debian.org/tracker/source-package/%s"}.get(info["id"])
	if page:
		links += [("Security fixes in " + name, page % name) for name in list(packages)[:MAX_LINKS]]
	links.append({
		"ubuntu": ("Ubuntu security notices", "https://ubuntu.com/security/notices"), "debian": ("Debian security information", "https://www.debian.org/security/"),
	}.get(info["id"], ("", "")))
	steps = [
		"Open a terminal on this system, or connect with ssh.",
		"Install the waiting updates (admin): %s" % upgradeCommand(tool, info),
		"Read the list it shows, then answer y.",
		"Ask whether it needs a restart: %s%s" % (RESTART_CHECK[tool], "   (if the file is there, it does)" if tool == "apt" else ""),
		"If it does, warn the people using it, then (admin): sudo reboot", AGAIN,
	]
	if tool == "dnf" and info["id"] == "amzn":
		steps.insert(1, "Good to know: Amazon Linux stays on the release it was built with, so a plain dnf upgrade says \"Nothing to do\" while fixes are waiting. The --releasever=latest part gets you past that.")
		links.append(("How Amazon Linux releases work", "https://docs.aws.amazon.com/linux/al2023/ug/deterministic-upgrades-usage.html"))
	return steps, links


def staleSteps(tool):
	return [
		"Refresh the package lists (admin): %s" % REFRESH[tool],
		"If that shows errors, check the network connection and that the distribution's security repository is turned on.",
		AGAIN,
	], []


def restartSteps():
	return ["Save open work and warn anyone who's using this system.", "Restart it (admin). Until you do, the old, vulnerable code is still what's running.", AGAIN], []


def supportSteps(name, windows, page=""):
	return [
		"Plan an upgrade of %s to a release that still gets security fixes." % name,
		"If your organization pays for extended support (ESU, ELS, LTSS or Ubuntu Pro), check that this system is enrolled, then turn on \"Paid extended support is in place\" under Edit gates, System updates.",
		AGAIN,
	], [("Microsoft lifecycle dates", "https://learn.microsoft.com/lifecycle/products/")] if windows else [("Support end dates", "https://endoflife.date/")]


def startSteps(names, windows):
	name = names[0] if names else ""
	if windows:
		return [
			"Open services.msc (admin) and find %s." % name if name else "Look in services.msc for the agent's service.",
			"Set its startup type to Automatic, then choose Start.",
			"If it stops again or isn't in the list, reinstall the agent.", AGAIN,
		]
	return [
		"Start it and keep it on after a restart (admin): sudo systemctl enable --now %s" % name if name else "The files are there but no service is set up, so reinstall the agent.",
		"If it stops again, read why: sudo journalctl -u %s -n 50" % name if name else "Start its service after installing.", AGAIN,
	]


CROWDSTRIKE = [("CrowdStrike Falcon console", "https://falcon.crowdstrike.com/")]


def crowdstrikeSteps(state, windows, tool=None, info=None):
	if state == "missing":
		steps = ["Get the sensor installer from your software portal, or in the Falcon console under Host setup and management, Sensor downloads. Copy your customer ID (CID) from the same page."]
		if windows:
			steps += ["Install it from an admin command prompt (admin): WindowsSensor.exe /install /quiet /norestart CID=<your CID>", "Give it a few minutes to reach the cloud."]
		else:
			steps += [
				"Pick the package made for %s. The wrong one can install fine and then protect nothing." % info["name"].split(" (")[0],
				"Copy it to this system, go to that folder and install it (admin): %s" % (INSTALL.get(tool, INSTALL["dnf"]) % "falcon-sensor*"),
				"Tell it who you are (admin): sudo /opt/CrowdStrike/falconctl -s --cid=<your CID>",
				"Start it, now and after every restart (admin): sudo systemctl enable --now falcon-sensor",
				"Check that it's alive: systemctl status falcon-sensor   has to say active (running).",
			]
		return steps + [AGAIN], CROWDSTRIKE
	if windows:
		return [
			"Restart the system. The sensor's driver loads at startup and can't be started by hand.",
			"Check it in a command prompt: sc query csagent   and   sc query CSFalconService. Both have to say RUNNING.",
			"Still not running? Call your security team before you reinstall. Turning off the sensor is one of the first things an attacker does.", AGAIN,
		], CROWDSTRIKE
	return startSteps(["falcon-sensor"], False), CROWDSTRIKE


def reducedSteps():
	return [
		"Update the sensor to the newest version your security team allows (admin): it has to support the running kernel.",
		"If there's no newer sensor, start the previous kernel until there is one.",
		"Check it (admin): sudo /opt/CrowdStrike/falconctl -g --rfm-state   has to say false.", AGAIN,
	], CROWDSTRIKE


def noAgentIdSteps():
	return [
		"Check that a customer ID is set (admin): sudo /opt/CrowdStrike/falconctl -g --cid",
		"Check that this system can reach the CrowdStrike cloud on port 443, through the proxy if there is one.",
		"Restart the sensor (admin): sudo systemctl restart falcon-sensor", AGAIN,
	], CROWDSTRIKE


PROXIED = ("Proxied DNS records", "https://developers.cloudflare.com/dns/proxy-status/")
TUNNEL = ("Cloudflare Tunnel", "https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/")


def cloudflareSetup():
	return [
		"Is the public domain in your Cloudflare account yet? If not, add it.",
		"Publish the system through Cloudflare: either a DNS record with the proxy on (orange cloud), or a Cloudflare Tunnel, which needs no open inbound port.",
		"Lock the back door: let the firewall accept web traffic only from Cloudflare's addresses. Otherwise attackers just walk around it.",
		"Answer yes, fill in the public host name, tick the online check and run the checks again.",
	], [("Add a site to Cloudflare", "https://developers.cloudflare.com/fundamentals/manage-domains/add-site/"), PROXIED, TUNNEL, ("Cloudflare addresses for the firewall", "https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/")]


def cloudflareWrong():
	return [
		"In the Cloudflare dashboard, open DNS and check that the record for this host name has the proxy on (orange cloud).",
		"If the system uses a tunnel, start its service: Cloudflared in services.msc, or sudo systemctl enable --now cloudflared (admin).",
		"DNS changes can take a few minutes to arrive. Then run the checks again.",
	], [PROXIED, TUNNEL]


def cloudflareUnsure():
	return [
		"Fill in the public host name and tick the online check, then run the checks again.",
		"If this network only sees internal addresses, open the site from outside and look for the reply header cf-ray.",
	], [PROXIED]


def answerSteps():
	return ["Answer the question at the top of the window, or with --answer in the terminal.", AGAIN], []
