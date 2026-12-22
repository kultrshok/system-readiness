#!/usr/bin/env python3
# build_guide: makes "User Guide.pdf" from the text below and docs/images. Needs reportlab on the build computer only.
"""python tools/build_guide.py"""

import sys
from pathlib import Path

from reportlab.lib.colors import HexColor, white
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.utils import ImageReader
from reportlab.platypus import BaseDocTemplate, Frame, Image, KeepTogether, NextPageTemplate, PageBreak, PageTemplate, Paragraph, Preformatted, Spacer, Table, TableStyle

ROOT = Path(__file__).resolve().parent.parent
IMAGES = ROOT / "docs" / "images"
OUT = ROOT / "User Guide.pdf"
VERSION = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
NAVY, INK, GREY, LINE, SOFT, RED, AMBER, GREEN = map(HexColor, ("#1E3A5F", "#1F2937", "#6B7280", "#D1D5DB", "#F3F4F6", "#B91C1C", "#B45309", "#15803D"))
WIDTH = letter[0] - 108

BODY = ParagraphStyle("body", fontName="Helvetica", fontSize=10.5, leading=15, textColor=INK, spaceAfter=7)
H1 = ParagraphStyle("h1", parent=BODY, fontName="Helvetica-Bold", fontSize=19, leading=23, textColor=NAVY, spaceAfter=9)
H2 = ParagraphStyle("h2", parent=BODY, fontName="Helvetica-Bold", fontSize=12.5, leading=16, textColor=NAVY, spaceBefore=8, spaceAfter=4, keepWithNext=1)
STEP = ParagraphStyle("step", parent=BODY, leftIndent=20, bulletIndent=2, spaceAfter=4)
CAPTION = ParagraphStyle("caption", parent=BODY, fontSize=9, leading=12, textColor=GREY, spaceBefore=3, spaceAfter=10)
CODE = ParagraphStyle("code", fontName="Courier", fontSize=9, leading=12.5, textColor=INK, backColor=SOFT, borderPadding=6, leftIndent=6, rightIndent=6, spaceBefore=7, spaceAfter=13)
CELL = ParagraphStyle("cell", parent=BODY, fontSize=9.3, leading=12.5, spaceAfter=0)
HEAD = ParagraphStyle("head", parent=CELL, fontName="Helvetica-Bold", textColor=white)


def para(text):
	return Paragraph(text, BODY)


def steps(*lines):
	return [Paragraph(line, STEP, bulletText="%d." % number) for number, line in enumerate(lines, 1)]


def bullets(*lines):
	return [Paragraph(line, STEP, bulletText="\u2022") for line in lines]


def code(text):
	return Preformatted(text, CODE)


def picture(name, caption, width=WIDTH):
	path = str(IMAGES / name)
	wide, high = ImageReader(path).getSize()
	frame = Table([[Image(path, width, width * high / wide)]], colWidths=[width], style=TableStyle([
		("BOX", (0, 0), (-1, -1), 0.75, LINE), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
	return KeepTogether([frame, Paragraph(caption, CAPTION)])


def table(widths, *rows):
	cells = [[Paragraph(text, HEAD if number == 0 else CELL) for text in row] for number, row in enumerate(rows)]
	return Table(cells, colWidths=[WIDTH * share for share in widths], repeatRows=1, spaceAfter=10, style=TableStyle([
		("BACKGROUND", (0, 0), (-1, 0), NAVY), ("LINEBELOW", (0, 1), (-1, -1), 0.5, LINE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
		("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))


def cover(page, doc):
	page.saveState()
	page.setFillColor(NAVY)
	page.rect(0, 0, *letter, stroke=0, fill=1)
	page.setFillColor(white)
	page.setFont("Helvetica-Bold", 38)
	page.drawString(54, 560, "Is this system ready?")
	page.setFont("Helvetica", 17)
	page.drawString(54, 526, "Prove it before you plug it in.")
	page.setFont("Helvetica", 12)
	page.drawString(54, 80, "System Readiness %s   |   User guide for Windows and Linux" % VERSION)
	for number, (color, text) in enumerate(((GREEN, "PASSED"), (AMBER, "WARNING"), (RED, "BLOCKED"))):
		page.setFillColor(color)
		page.rect(54 + number * 128, 440, 116, 38, stroke=0, fill=1)
		page.setFillColor(white)
		page.setFont("Helvetica-Bold", 13)
		page.drawCentredString(112 + number * 128, 454, text)
	page.restoreState()


def footer(page, doc):
	page.saveState()
	page.setFont("Helvetica", 8.5)
	page.setFillColor(GREY)
	page.drawString(54, 32, "System Readiness %s" % VERSION)
	page.drawRightString(letter[0] - 54, 32, str(doc.page))
	page.restoreState()


def story():
	s = [NextPageTemplate("page"), PageBreak()]
	s += [Paragraph("What is this?", H1),
		para("Attackers don't break in through your best system. They walk in through the one somebody forgot. This tool checks one system, one gate at a time, before it goes to work."),
		para("Every gate ends in one of three ways:"),
		table((0.2, 0.8), ("Result", "What it means"),
			("<b><font color='#15803D'>Pass</font></b>", "Checked, and it's good."),
			("<b><font color='#B45309'>Warning</font></b>", "You still get your certificate, but the warning is printed on it."),
			("<b><font color='#B91C1C'>Red</font></b>", "Blocked. No certificate until it's fixed. The tool tells you why and walks you through the fix.")),
		para("<b>If it can't check something, that counts as failed.</b> \"I couldn't look\" is not the same as \"it's fine\"."),
		para("The tool only looks. It doesn't install, change or fix anything on the system. The fixing is yours."),
		Paragraph("What you need", H2)]
	s += bullets("Windows 10, 11 or Server 2016 and later, 64-bit. Or a 64-bit Linux: Red Hat and its relatives, Debian, Ubuntu, Amazon Linux, Fedora or SUSE.",
		"Nothing to install and no admin rights. A few of the <i>fixes</i> need admin. Those steps say so.",
		"Internet access helps, so the CVE list is fresh. No internet? See \"No internet on that system\" near the end.")

	s += [PageBreak(), Paragraph("Run it on Windows", H1)]
	s += steps("Unzip the whole folder somewhere you can write to, such as your Documents folder. Don't run it from inside the zip.",
		"Double-click <b>System Readiness.cmd</b>.",
		"On a server, answer the question at the top: is it internet facing? Not sure? Ask the network team. Don't guess.",
		"Press <b>Run checks</b>. The first run can take a few minutes, because Windows Update takes its time.",
		"Red or warning? Press <b>How to fix it</b> on that gate and follow the steps. Then run the checks again.",
		"All clear? Press <b>Save certificate</b>.")
	s += [Spacer(1, 6), picture("start.png", "Rest the mouse on anything for a hint. Here it explains what \"internet facing\" means.", WIDTH * 0.88),
		para("Want to practice first? <b>Try a Simulation.cmd</b> opens the tool on a made-up server that fails most gates. Your own computer isn't checked. The yellow bar tells you it's a simulation.")]

	s += [PageBreak(), Paragraph("Something's red. Now what?", H1),
		para("Good. You found it before somebody else did. Every red gate and every warning tells you three things: why it matters, what was found, and how to fix it."),
		picture("fix-steps.png", "How to fix it on the Known CVEs gate. Steps in order, links at the end.", WIDTH * 0.85)]
	s += bullets("<b>Copy steps</b> puts the steps on the clipboard, ready for a ticket.",
		"<b>Save fix list</b> writes everything that's open to one PDF. Hand it to whoever does the work.",
		"Steps marked (admin) need admin rights. Don't have them? That's what the fix list is for.",
		"Start with anything marked <b>exploited</b>. Attackers are using it right now.")

	s += [PageBreak(), Paragraph("Run it on Linux", H1), para("Unpack it and start it. Use the arm64 file on ARM systems, such as AWS Graviton."),
		code("tar xzf SystemReadiness-%s-linux-x64.tar.gz\ncd SystemReadiness-%s-linux-x64\n./system-readiness.sh" % (VERSION, VERSION)),
		para("With a desktop, you get the same window as on Windows. On a server without a screen, it walks you through in the terminal: it asks the questions, runs the checks, then takes you through the fixes one at a time. The commands match the distribution it's running on."),
		picture("terminal.png", "A made-up Amazon Linux server. Press Enter for the next problem, or q to stop.", WIDTH * 0.72)]
	s += bullets("Want the walk-through even with a desktop? <font face='Courier'>./system-readiness.sh --guide</font>",
		"You don't need root. Two things can only be seen by root, though: the health of the CrowdStrike sensor and, on some systems, the package list. If the tool needs it, it tells you.",
		"Text in the window looks blocky? The tool is using its own Python. Install your distribution's python3-tk (or python3-tkinter) package and it looks better. Or use --guide.")
	s += [Paragraph("Which commands it uses to look", H2),
		table((0.42, 0.58), ("Distribution", "How it finds open updates"),
			("Red Hat, Rocky, Alma, Oracle, CentOS, Fedora", "dnf updateinfo (yum on version 7)"),
			("Debian, Ubuntu", "apt, a dry run that changes nothing"),
			("Amazon Linux 2023", "dnf updateinfo with <i>--releasever=latest</i>. Without that, Amazon Linux says \"nothing to do\" while fixes are waiting."),
			("Amazon Linux 2", "yum updateinfo"),
			("SUSE, openSUSE", "zypper list-patches"))]

	s += [PageBreak(), Paragraph("What it checks", H1),
		para("A suite of common tools was selected as a draft. Use something else? Swap it under Edit gates."),
		table((0.19, 0.12, 0.69), ("Gate", "If it fails", "What it looks at"),
			("<b>CrowdStrike agent</b>", "Red", "Is the Falcon sensor installed and running? On Linux with root, also whether it has an agent ID and isn't in reduced functionality mode."),
			("<b>System updates</b>", "Red", "Security updates waiting, a restart that's still needed, and whether the operating system is still supported. Other updates are a warning."),
			("<b>Known CVEs</b>", "Red", "Windows: every installed program is compared with the national CVE list (NVD) and the CISA list of CVEs that attackers are using. Linux: the distribution's own security advisories."),
			("<b>Cloudflare</b>", "Red", "Servers only. Is the system internet facing? If so, is Cloudflare set up? Then it checks: the public name has to point to Cloudflare, or the Cloudflare tunnel on this system has to be connected. Said to be done but can't be confirmed is a warning."),
			("<b>Zscaler agent</b>", "Red", "Is the Client Connector installed and its tunnel service running? Installed but stopped is a warning."),
			("<b>Tanium agent</b>", "Red", "Is the client installed? Installed but stopped is a warning."),
			("<b>Cribl agent</b>", "Warning", "Is it installed and running?")),
		para("Everything in the \"If it fails\" column can be changed. See Edit gates."),
		Paragraph("Workstation or server?", H2),
		para("The tool works it out and shows it behind the operating system. A workstation skips the Cloudflare gate. Windows says which one it is. On Linux the tool goes by the edition, the kind of computer and whether it starts with a desktop. In doubt it's a server, because servers get more checks. Under Edit gates you pick which kind each gate is for."),
		Paragraph("What it can't see", H2)]
	s += bullets("Programs that don't show up in the installed programs list, such as a portable copy in a folder.",
		"Programs it can't match to the CVE list. It doesn't skip them quietly. It names them in a warning so you can check them by hand.",
		"On Linux: containers, snap, flatpak and anything unpacked by hand under /opt.",
		"A CVE nobody has published yet. A pass means ready today, not safe forever. Run it again next month.")

	s += [PageBreak(), Paragraph("Your certificate", H1), para("No red gates? You've earned it. The certificate shows the system name, the operating system, the date, who ran the checks, every gate that passed, and any warnings. Warnings stay on it on purpose. Nobody should be surprised later."),
		picture("certificate.png", "A certificate for a made-up system.", WIDTH * 0.85)]

	s += [PageBreak(), Paragraph("Come back to it later", H1),
		para("Every run is saved by itself, blocked or passed, in the <b>history</b> folder next to the tool. One file per run, holding one long base64 string with the gate checks and the certificate inside. Can't write there? It goes in your user folder instead."),
		picture("past-checks.png", "Past checks. Open one, save its certificate again, or open one that someone sent you as text.", WIDTH * 0.85)]
	s += bullets("Moving to another computer? Copy the files in the history folder along.",
		"On a server: <font face='Courier'>./system-readiness.sh --open history/FILE.txt</font>",
		"<b>Base64 isn't encryption.</b> Anyone with the string can read it, and it lists what's wrong with that system. Treat it like the report it is.")

	s += [PageBreak(), Paragraph("Check another system", H1),
		para("You don't have to stand in front of it. Press <b>Another system</b> and type its host name or IP address. For a computer, the tool finds out by itself how to get in. Network devices are on the next page."),
		picture("another-system.png", "Pick what it is, then fill in where it is. Leave the user name empty to go in as yourself.", WIDTH * 0.72),
		table((0.3, 0.7), ("The other system", "What it needs"),
			("Linux", "Its SSH server running. Sign in with your key or password. Root sees everything, a normal user almost everything."),
			("Windows, from Windows", "PowerShell remoting turned on, and an account that's an admin there. Use the host name if you can: Windows often refuses an IP address."),
			("Windows, from Linux", "The OpenSSH server running on it.")),
	]
	s += bullets("Nothing gets copied to it and nothing stays behind.",
		"The password is asked by Windows or by ssh. This tool never sees it on Windows, and never keeps it anywhere.",
		"New system? ssh asks whether you trust its key. Compare it with what the admin gives you. A changed key means stop and ask.",
		"In a terminal: <font face='Courier'>--guide --remote web01 --user admin</font>. Another SSH port: web01:2222.")
	s += [Paragraph("Or run it from a share", H2),
		para("Put the folder on a share or a stick and start it from there. Several computers can use one copy at the same time, with the same gates and the same CVE list. If the folder is read-only, reports go in your own user folder. A Linux system that can't start programs from the share? Copy the folder over.")]

	s += [PageBreak(), Paragraph("Check a network device", H1),
		para("Switches, routers and firewalls run for years without anyone looking. That's why attackers like them. Press <b>Another system</b>, pick the make, and choose how to reach it."),
		table((0.14, 0.4, 0.46), ("Way in", "Works for", "What you need"),
			("<b>SSH</b>", "Cisco IOS, IOS XE, NX-OS, IOS XR and ASA, Juniper, Arista, Palo Alto, Fortinet, Aruba, Check Point", "An account that may see the whole configuration. It doesn't have to change anything."),
			("<b>API</b>", "Arista, Nexus, Palo Alto, Fortinet, F5, Meraki", "An API key, or a user name and password. They stay in memory and are gone when you close the tool."),
			("<b>SNMP</b>", "Any make", "Version 3 with a password, or a community. It only tells the version and which ports are up, so most gates stay red.")),
		picture("network-device.png", "A made-up switch that fails most gates.", WIDTH * 0.62)]
	s += bullets("<b>It only types commands that look</b>, such as show and get.",
		"The device shows a certificate nobody knows? The tool shows you its fingerprint. Compare it on the device before you say yes.",
		"Out of the box no version is approved. Under Edit gates, Network: approved version, write down the ones you tested, such as cisco-ios 17.9.5.")
	s += [PageBreak(), Paragraph("What it checks there", H1),
		table((0.3, 0.12, 0.58), ("Network gate", "If it fails", "What it looks at"),
			("<b>Approved version</b>", "Warning", "Is it at or above the version you approved for this make?"),
			("<b>Known CVEs</b>", "Red", "Its software against the national CVE list and the list of CVEs that attackers use."),
			("<b>Clock in sync</b>", "Red", "Does it follow a time server right now?"),
			("<b>Logs sent to a server</b>", "Red", "Is there a log server? You can name the ones it has to use."),
			("<b>Safe ways in</b>", "Red", "Telnet, plain HTTP and SNMP names like public. SNMP v2c with a name of its own is a warning."),
			("<b>Central sign-in</b>", "Warning", "TACACS+, RADIUS, LDAP or SAML instead of accounts that only exist on the device."),
			("<b>Configuration saved</b>", "Red", "Would it come back the same after a power cut?"),
			("<b>Hardware and load</b>", "Red", "Power supplies, fans, sensors. A busy processor or full memory is a warning."),
			("<b>Failover partner</b>", "Red", "If there's one, could it take over right now?")),
		Paragraph("Appliances in Azure", H2),
		para("A firewall in the cloud can be perfect inside and wide open around it. Fill in its Azure resource ID and the tool checks that side too. <b>Find in Azure</b> lists them all. The Reader role is enough."),
		table((0.3, 0.12, 0.58), ("Azure gate", "If it fails", "What it looks at"),
			("<b>Running and healthy</b>", "Red", "Power, setup, Resource Health, and the connections of a VPN gateway."),
			("<b>No open management</b>", "Red", "Can the whole internet reach SSH, HTTPS and the like? It reads public addresses, load balancers and security rules."),
			("<b>Traffic goes through it</b>", "Red", "IP forwarding on, and routes that lead to it."),
			("<b>Survives a failure</b>", "Warning", "A partner in another zone, or more than one zone."),
			("<b>Logs are kept</b>", "Red", "Azure Firewall, VPN gateway and Application Gateway: do the logs go anywhere?"),
			("<b>Protection turned on</b>", "Red", "Threat intelligence on, web application firewall blocking, no Basic gateway.")),
		Paragraph("All of them in one go", H2),
		para("Copy <b>devices.example.ini</b> to devices.ini, fill in your devices, and run them all. No passwords in that file: they come from environment variables, or the tool asks."),
		code("./system-readiness.sh --devices devices.ini --json all.json")]

	s += [PageBreak(), Paragraph("See them all at once", H1),
		para("One green system tells you nothing about the other forty. Every system you check goes on a list by itself. Press <b>Dashboard</b> and you see where they all are."),
		picture("dashboard.png", "Thirty made-up systems. Rest the mouse on a bar for the numbers, click it to see those systems.", WIDTH * 0.8)]
	s += bullets("<b>Where they are:</b> by block, by kind or by operating system. Two clicks: the button, then the bar.",
		"<b>What fails most:</b> fix the top one first. It clears the most systems.",
		"<b>Over time:</b> is it getting better or worse?",
		"\"Couldn't be checked\" means the last try didn't get through. It's not a pass, whatever the check before that said.")
	s += [PageBreak(), Paragraph("Work with the list", H1),
		picture("dashboard-list.png", "One click on Databases. Pick a system to see what's wrong and how to fix it.", WIDTH * 0.85),
		Paragraph("Make your own blocks", H2),
		para("Mark systems with Ctrl or Shift, press <b>Put in a block</b> and give it a name. Lots of systems? Let their names do the work, in settings.ini:"),
		code("[blocks]\nWeb servers = web*, www*\nBranch office = 10.20.0.0/16, br-*"),
		Paragraph("Reports for other tools", H2),
		para("Press <b>Export reports</b>, or let a daily task run <font face='Courier'>--export FOLDER --force</font>."),
		table((0.24, 0.76), ("File", "What it's for"),
			("dashboard.html", "The charts and the list on one page. Send it to a manager, it opens in any browser."),
			("systems.csv", "One line per system, for spreadsheets and other tools."),
			("findings.csv", "One line per problem, ready for a ticket system."),
			("systems.md", "Everything as Markdown, for a wiki.")),
		para("Have older checks, or reports from Group Policy? <b>Import reports</b> puts a whole folder on the list. A team can share one list: set <b>systems_folder</b> in settings.ini to a share."),
		para("<b><font color='#B91C1C'>This is confidential.</font></b> The list and every report from it say what's wrong with each of your systems. To an attacker that's a shopping list. Keep the folder and the files to people who need them. The tool sends them nowhere.")]

	s += [PageBreak(), Paragraph("Run it everywhere", H1),
		para("One system is good. All of them is better. Group Policy can run the checks every day on every computer, and the reports land in one folder. The steps are in <b>gpo/README.md</b>, from the shares to the policy."),
		para("Then make one overview:"),
		code("readiness.py --collect \\\\server\\ReadinessReports --to C:\\Reports \\\n    --max-age 7 --expected computers.txt"),
		picture("overview.png", "The overview, worst first. The top one never reported. Start there.", WIDTH * 0.95),
		Paragraph("Decide what gets written", H2),
		para("<b>settings.ini</b> says where reports go, in which formats, under which names, and what to answer when nobody is there to ask. Every line is explained in the file."),
		table((0.24, 0.76), ("Format", "What you get"),
			("base64", "Everything in one string, certificate included. Past checks and the overview read this one."),
			("json", "For other programs. README.md lists the fields."),
			("csv", "One line for a spreadsheet."),
			("certificate, fixlist", "The PDFs.")),
		Paragraph("CrowdStrike Fusion SOAR", H2),
		para("The Foundry app in its own download gives your Fusion workflows two actions: start the checks on a host, and read its last result. Its README has the steps. A host without a working sensor can't answer there, so keep an eye on the overview too.")]

	s += [PageBreak(), Paragraph("Edit gates", H1), para("Your rules, your gates. Press <b>Edit gates</b> to change what's red and what's a warning, switch a gate off, remove it, or add a new one."),
		picture("edit-gates.png", "Changes are saved in gates.json, next to the tool.", WIDTH * 0.68),
		table((0.33, 0.67), ("Kind of gate you can add", "For example"),
			("Agent or service", "The backup agent has to be running"),
			("Program or package", "A program has to be there, at this version or later. Or it mustn't be there at all."),
			("File or folder", "A settings file has to exist"),
			("Local network port", "Port 23 has to be closed"),
			("Windows registry value", "A policy has to be set"),
			("Network devices and Azure", "A port has to be up, a show command has to say something, or an SNMP value has to match"),
			("Question to the person", "Has the owner been written down? Yes or no.")),
		para("Write your own \"why it matters\" and \"how to fix it\" for each gate. Web addresses become links. Start a line with Windows:, Linux:, Debian:, Red Hat:, Amazon:, SUSE: or a maker such as Cisco: to show it only there."),
		para("Want every system on the same rules? Copy gates.json to each one. Made a mess? <b>Back to the standard gates</b>.")]

	s += [PageBreak(), Paragraph("How it works", H1)]
	s += bullets("It carries its own copy of Python in the runtime folder. That's why there's nothing to install.",
		"It asks the system with ordinary read-only questions: the list of services, the list of programs, the update tools that are already there. A network device gets show commands or the same kind of question through its API.",
		"For Windows and network devices it downloads the CVE list from nvd.nist.gov and www.cisa.gov, at most once a day. The comparing happens on your computer. <b>What you run is never sent anywhere.</b>",
		"With your ok, it opens the public host name you typed, to see whether Cloudflare answers.",
		"A CVE list older than 7 days counts as failed. Old news is how things get missed.")
	s += [Paragraph("No internet on that system", H2)]
	s += steps("On a computer with internet, press <b>Update CVE list</b>. The list is the file <b>cve.db</b> in the data folder.",
		"Carry cve.db over.", "Press <b>Load CVE list</b> on the other system and pick it.")
	s += [Paragraph("For scripts", H2),
		code("./system-readiness.sh --cli --answer cloudflare.facing=no \\\n    --certificate certs/ --json result.json"),
		para("On Windows it's the same with \"System Readiness.cmd\". Exit code 0 is passed, 1 is blocked, 2 means it couldn't run. --help lists everything."),
		Paragraph("If the tool itself trips", H2),
		table((0.42, 0.58), ("What you see", "What to do"),
			("Windows says it protected your PC", "The file came from the internet. Check that you got it from the release page or your own team, then right-click the zip, Properties, Unblock, and unzip it again."),
			("The Windows Update check fails", "The Windows Update service may be off or managed. Try Settings, Windows Update, Check for updates, then run the checks again."),
			("The CVE list can't be downloaded", "A proxy or firewall is in the way. Use the steps for a system without internet."),
			("Something else went wrong", "Look in the error log. Windows: %APPDATA%\\SystemReadiness\\logs\\errors.log. Linux: ~/.config/SystemReadiness/logs/errors.log.")),
		Paragraph("Pop quiz", H2)]
	s += steps("The Tanium gate passes, but the CrowdStrike gate couldn't be checked. Do you get a certificate?",
		"You installed all the updates, and the gate is still red. What did you forget?",
		"Somebody asks for your history file \"just to have a look\". What's in it?")
	s += [Paragraph("Answers: 1. No. Couldn't check counts as failed. 2. The restart. 3. A list of everything that's wrong with your system. Ask why they need it.", CAPTION)]
	return s


def main():
	doc = BaseDocTemplate(str(OUT), pagesize=letter, leftMargin=54, rightMargin=54, topMargin=54, bottomMargin=54, title="System Readiness: user guide", author="", subject="How to use the tool, what it checks and how it works", invariant=1)
	frame = Frame(54, 54, WIDTH, letter[1] - 108, 0, 0, 0, 0)
	doc.addPageTemplates([PageTemplate("cover", [frame], onPage=cover), PageTemplate("page", [frame], onPage=footer)])
	doc.build(story())
	print(OUT.name)
	return 0


if __name__ == "__main__":
	import crash_log
	sys.exit(crash_log.run("SystemReadiness", main))
