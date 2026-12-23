#!/usr/bin/env python3
# fixes: the remediation steps and links shown when a gate fails. Text only, no checks.
"""Each function returns (steps, links). Steps are short sentences in order, links are (label, address) pairs."""

import re

ADMIN = "Steps marked (admin) need admin rights on Windows or sudo on Linux. Without them, pass this list to an administrator."
NVD = "https://nvd.nist.gov/vuln/detail/"
EXPLOITED = ("CISA list of exploited CVEs", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog")
AGAIN = "Run the checks again to verify the fix."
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
	"Select Update CVE list. It requires access to nvd.nist.gov and www.cisa.gov, through the proxy if there is one.",
	"Offline system: update the list on a connected computer, copy its data/cve.db over and select Load CVE list.", AGAIN,
], [("NVD", "https://nvd.nist.gov/vuln/data-feeds")])


def cveSteps(name, version, fixed, after, advice, exploited, isWindows, partly="", newer=""):
	"""`partly` says what an earlier version than `after` already fixes, `newer` is a later version installed beside this one."""
	steps = []
	if exploited:
		steps.append("Priority: at least one of these is under active exploitation.")
	if isWindows:
		steps += [
			"Open Settings, then Windows Update, and choose Check for updates. On a managed server, approve the newest cumulative update in your patch tool instead.",
			"Install everything it offers (admin), then restart.",
		]
		if fixed:
			steps.append("Check the build: press Windows+R and run winver. The build must be %s or later." % fixed.split(".", 2)[-1])
		return steps + [AGAIN]
	if newer:
		steps.append("Version %s is already installed next to it. Uninstall the old %s: Settings, Apps, Installed apps (admin). If a program depends on it, update that program first." % (newer, version))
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
		steps.append("There is no fixed version listed for %s yet. See the CVE pages below for the vendor's guidance." % name)
	steps.append(advice or "Get the update from the vendor's own site or your software portal, and install it over the current version (admin).")
	steps.append("If it is not in use, uninstall it: Settings, Apps, Installed apps.")
	if not fixed and not after:
		steps.append("If it must remain, obtain risk acceptance, then add the CVE number and the reason under Edit gates, Known CVEs, Accepted CVEs.")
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
		"Restart when prompted, then run the checks again.",
	]
	if any("(hidden on this system)" in title for title in updates):
		steps.insert(1, "An update is hidden on this system, so Windows Update will not offer it. Unhide it, or install it from the update catalog.")
	return steps, links


def searchFailed():
	return [
		"Check that this system has a network connection and can reach its update server (Windows Update or WSUS).",
		"Check that the Windows Update service is not disabled: run services.msc and look for Windows Update.",
		"Checking this system from another computer? Some systems only answer this on the spot. Run the tool on the system itself.",
		"Open Settings, then Windows Update, and choose Check for updates. Note any error code shown there.",
		AGAIN,
	], [("Troubleshoot Windows Update", "https://learn.microsoft.com/troubleshoot/windows-client/installing-updates-features-roles/troubleshoot-windows-update-issues")]


UPGRADE = {
	"apt": "sudo apt update && sudo apt full-upgrade", "dnf": "sudo dnf upgrade --refresh", "yum": "sudo yum update", "zypper": "sudo zypper refresh && sudo zypper patch",
}
INSTALL = {"apt": "sudo apt install ./%s.deb", "dnf": "sudo dnf install ./%s.rpm", "yum": "sudo yum install ./%s.rpm", "zypper": "sudo zypper install ./%s.rpm"}
RESTART_CHECK = {"apt": "ls /var/run/reboot-required", "dnf": "sudo dnf needs-restarting -r", "yum": "sudo needs-restarting -r", "zypper": "sudo zypper needs-rebooting"}


def family(info):
	"""What people call it: Debian, Red Hat, Amazon or SUSE. Empty when it is none of them."""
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
		steps.insert(1, "Note: Amazon Linux stays on the release it was built with, so a plain dnf upgrade reports \"Nothing to do\" while fixes are pending. --releasever=latest includes them.")
		links.append(("How Amazon Linux releases work", "https://docs.aws.amazon.com/linux/al2023/ug/deterministic-upgrades-usage.html"))
	return steps, links


def staleSteps(tool):
	return [
		"Refresh the package lists (admin): %s" % REFRESH[tool],
		"If that shows errors, check the network connection and that the distribution's security repository is turned on.",
		AGAIN,
	], []


def restartSteps():
	return ["Notify users of this system and have them save open work.", "Restart it (admin). The vulnerable code stays loaded until the restart.", AGAIN], []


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
			"If it stops again or is not in the list, reinstall the agent.", AGAIN,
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
			steps += ["Install it from an admin command prompt (admin): WindowsSensor.exe /install /quiet /norestart CID=<your CID>", "Allow a few minutes for it to reach the cloud."]
		else:
			steps += [
				"Use the package built for %s. A mismatched package can install and provide no protection." % info["name"].split(" (")[0],
				"Copy it to this system, go to that folder and install it (admin): %s" % (INSTALL.get(tool, INSTALL["dnf"]) % "falcon-sensor*"),
				"Set the customer ID (admin): sudo /opt/CrowdStrike/falconctl -s --cid=<your CID>",
				"Enable and start it (admin): sudo systemctl enable --now falcon-sensor",
				"Verify the service: systemctl status falcon-sensor   has to say active (running).",
			]
		return steps + [AGAIN], CROWDSTRIKE
	if windows:
		return [
			"Restart the system. The sensor's driver loads at startup and cannot be started manually.",
			"Check it in a command prompt: sc query csagent   and   sc query CSFalconService. Both have to say RUNNING.",
			"If it is still not running, escalate to the security team before reinstalling: disabling the sensor is a common attacker action.", AGAIN,
		], CROWDSTRIKE
	return startSteps(["falcon-sensor"], False), CROWDSTRIKE


def reducedSteps():
	return [
		"Update the sensor to the newest version your security team allows (admin): it has to support the running kernel.",
		"If no newer sensor is available, boot the previous kernel until one is released.",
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
		"Add the public domain to the Cloudflare account if it is not there.",
		"Publish the system through Cloudflare: either a DNS record with the proxy on (orange cloud), or a Cloudflare Tunnel, which needs no open inbound port.",
		"Restrict the firewall to accept web traffic only from Cloudflare's address ranges, so the proxy cannot be bypassed.",
		"Answer yes, enter the public host name, select the online check and run the checks again.",
	], [("Add a site to Cloudflare", "https://developers.cloudflare.com/fundamentals/manage-domains/add-site/"), PROXIED, TUNNEL, ("Cloudflare addresses for the firewall", "https://developers.cloudflare.com/fundamentals/concepts/cloudflare-ip-addresses/")]


def cloudflareWrong():
	return [
		"In the Cloudflare dashboard, open DNS and check that the record for this host name has the proxy on (orange cloud).",
		"If the system uses a tunnel, start its service: Cloudflared in services.msc, or sudo systemctl enable --now cloudflared (admin).",
		"DNS changes can take several minutes to propagate. Then run the checks again.",
	], [PROXIED, TUNNEL]


def cloudflareUnsure():
	return [
		"Enter the public host name and select the online check, then run the checks again.",
		"If this network only sees internal addresses, open the site from outside and look for the reply header cf-ray.",
	], [PROXIED]


def answerSteps():
	return ["Answer the question at the top of the window, or with --answer in the terminal.", AGAIN], []
