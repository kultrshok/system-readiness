#!/usr/bin/env python3
# build_guide: makes "User Guide.pdf" from the text below and docs/images. Needs reportlab on the build computer only.
"""python tools/build_guide.py"""

import re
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
FRONT = ParagraphStyle("front", parent=H1)
TOC1 = ParagraphStyle("toc1", parent=BODY, fontName="Helvetica-Bold", fontSize=10, leading=12.5, textColor=NAVY, spaceBefore=3, spaceAfter=0)
TOC2 = ParagraphStyle("toc2", parent=BODY, fontSize=8.8, leading=10.8, spaceAfter=0)
IDX = ParagraphStyle("idx", parent=BODY, fontSize=10, leading=14, leftIndent=10, firstLineIndent=-10, spaceAfter=0)
CAPTION = ParagraphStyle("caption", parent=BODY, fontSize=9, leading=12, textColor=GREY, spaceBefore=3, spaceAfter=10)
CODE = ParagraphStyle("code", fontName="Courier", textColor=INK)
LABEL = ParagraphStyle("label", parent=BODY, fontName="Helvetica-Bold", fontSize=8, leading=10, textColor=GREY, spaceAfter=2, keepWithNext=1)
CELL = ParagraphStyle("cell", parent=BODY, fontSize=9.3, leading=12.5, spaceAfter=0)
HEAD = ParagraphStyle("head", parent=CELL, fontName="Helvetica-Bold", textColor=white)


def para(text):
	return Paragraph(text, BODY)


def steps(*lines):
	return [Paragraph(line, STEP, bulletText="%d." % number) for number, line in enumerate(lines, 1)]


def bullets(*lines):
	return [Paragraph(line, STEP, bulletText="\u2022") for line in lines]


def code(label, *lines):
	"""Lines to copy and paste. One command is one line: the type shrinks to fit, so the PDF never wraps or splits one."""
	size = min(9.0, (WIDTH - 20) / (0.6 * max(len(line) for line in lines)))
	style = ParagraphStyle("fit", parent=CODE, fontSize=size, leading=size + 4)
	box = Table([[Preformatted("\n".join(lines), style)]], colWidths=[WIDTH], style=TableStyle([
		("BACKGROUND", (0, 0), (-1, -1), SOFT), ("BOX", (0, 0), (-1, -1), 0.75, LINE), ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 10), ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
	return KeepTogether([Paragraph(label, LABEL), box, Spacer(1, 9)])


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


def part(title, text):
	"""The first words of a part, in a quiet box."""
	return Table([[Paragraph("<b>%s</b><br/>%s" % (title, text), BODY)]], colWidths=[WIDTH], spaceAfter=10, style=TableStyle([
		("BACKGROUND", (0, 0), (-1, -1), SOFT), ("LINEBEFORE", (0, 0), (0, -1), 4, NAVY), ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12), ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))


def note(text):
	"""A catch that is easy to miss, boxed beside an amber bar."""
	return Table([[Paragraph("<b><font color='#B45309'>Note</font></b><br/>" + text, CELL)]], colWidths=[WIDTH], spaceBefore=4, spaceAfter=10, style=TableStyle([
		("BACKGROUND", (0, 0), (-1, -1), SOFT), ("LINEBEFORE", (0, 0), (0, -1), 4, AMBER), ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12), ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))


# entry in the index, and the pattern that finds it in the text
INDEX = [(term, re.compile(pattern, re.I)) for term, pattern in (
	("API keys", r"API key"), ("Azure", r"\bAzure\b"), ("Azure gates", r"Azure gates"), ("Base64 history", r"base64"),
	("Blocks", r"\bblocks?\b(?! certification)"), ("Certificate, device (fingerprint)", r"fingerprint"), ("Certificate, readiness", r"save certificate|certificate records|PDF certificate"),
	("Cloudflare gate", r"Cloudflare"), ("Command line options", r"--[a-z]{3}"), ("Cribl gate", r"Cribl"), ("CrowdStrike gate", r"CrowdStrike (agent|sensor|gate)|Falcon sensor"),
	("CSV reports", r"\bCSV\b|\.csv"), ("CVE list", r"CVE (list|data|updater|download|transfer)|cve\.db"), ("Dashboard", r"Dashboard"), ("devices.ini", r"devices\.ini"),
	("Domain Computers", r"Domain Computers"), ("Environment variables", r"environment variable|READINESS_"), ("errors.log", r"errors\.log|log_folder"), ("Exit codes", r"exit code|Last Run Result"),
	("Export", r"\bexport"), ("Foundry app", r"Foundry"), ("Gates, editing", r"Edit gates|gates\.json"), ("Group Policy", r"Group Policy|gpupdate"), ("History folder", r"history"),
	("JSON output", r"\bJSON\b(?!.*gates\.json)|--json"), ("Linux", r"\bLinux\b"), ("Network devices", r"network device"), ("Offline systems", r"offline system|Offline CVE"),
	("Permissions", r"\brights\b|icacls|Reader role"), ("PowerShell remoting", r"remoting"), ("Remediation", r"How to fix it|fix list|fix steps"), ("Remote systems", r"remote (system|target|check|Windows|Linux)|--remote"),
	("Scheduled runs", r"scheduled|crontab"), ("settings.ini", r"settings\.ini"), ("Share, network", r"\bshares?\b"), ("Simulation (test mode)", r"simulat"), ("SNMP", r"SNMP"),
	("SSH", r"\bSSH\b"), ("System list", r"system list|added to a list"), ("Tanium gate", r"Tanium"), ("Updates gate", r"(System|Security) updates|Updates gate|Windows Update"),
	("Warnings", r"\bwarnings?\b"), ("Windows", r"\bWindows\b"), ("Zscaler gate", r"Zscaler"))]


def textOf(item):
	"""All the words in one piece of the page, for the index."""
	if isinstance(item, str):
		return item
	if isinstance(item, (list, tuple)):
		return " ".join(textOf(one) for one in item)
	if isinstance(item, Paragraph):
		return item.getPlainText()
	if isinstance(item, Preformatted):
		return " ".join(item.lines)
	if isinstance(item, Table):
		return textOf(item._cellvalues)
	if isinstance(item, KeepTogether):
		return textOf(item._content)
	return ""


class Guide(BaseDocTemplate):
	"""Remembers where every heading and index word lands, for the contents and the index."""
	pages = {}
	found = {"toc": [], "index": {}}

	def beforeDocument(self):
		self.toc, self.terms, self.listing = [], {}, False

	def afterFlowable(self, flowable):
		style = getattr(flowable, "style", None)
		if style is FRONT:
			self.listing = True
		if style in (H1, H2):
			title = flowable.getPlainText()
			key = title if style is H1 else "%s#%d" % (title, len(self.toc))
			if style is H1:
				self.listing = title == "Index"
				self.pages[title] = self.page
			self.canv.bookmarkPage(key)
			self.canv.addOutlineEntry(title, key, 0 if style is H1 else 1)
			self.toc.append((0 if style is H1 else 1, title, key, self.page))
		if not self.listing:
			words = textOf(flowable)
			for term, pattern in INDEX:
				if pattern.search(words):
					self.terms.setdefault(term, {})[self.page] = True


def at(title):
	return "%s, <a href='#%s' color='#1D4ED8'>page %s</a>" % (title, title, Guide.pages.get(title, "00"))


def contents():
	rows = [[Paragraph("<a href='#%s'>%s</a>" % (key, title), TOC2 if level else TOC1), Paragraph(str(page), TOC2 if level else TOC1)] for level, title, key, page in Guide.found["toc"]]
	if not rows:
		return []
	style = [("VALIGN", (0, 0), (-1, -1), "BOTTOM"), ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 1), ("LINEBELOW", (0, 0), (-1, -1), 0.25, LINE)]
	style += [("LEFTPADDING", (0, number), (0, number), 20) for number, row in enumerate(Guide.found["toc"]) if row[0]]
	return [Table(rows, colWidths=[WIDTH - 30, 30], style=TableStyle(style))]


def pageList(numbers):
	"""3, 4, 5, 9 reads better as 3-5, 9."""
	runs = []
	for number in sorted(numbers):
		if runs and number == runs[-1][1] + 1:
			runs[-1][1] = number
		else:
			runs.append([number, number])
	return ", ".join(str(a) if a == b else "%d-%d" % (a, b) for a, b in runs)


def indexPages():
	entries = [Paragraph("%s&nbsp;&nbsp; %s" % (term, pageList(Guide.found["index"].get(term, {}))), IDX) for term, _ in sorted(INDEX, key=lambda one: one[0].lower())]
	half = (len(entries) + 1) // 2
	rows = [[entries[n], entries[half + n] if half + n < len(entries) else ""] for n in range(half)]
	return [Table(rows, colWidths=[WIDTH / 2, WIDTH / 2], style=TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]))]


def story():
	s = [NextPageTemplate("page"), PageBreak()]
	# ------------------------------------------------------------ contents and overview
	s += [Paragraph("Contents", FRONT), *contents()]

	s += [PageBreak(), Paragraph("Overview", H1),
		para("System Readiness evaluates a Windows or Linux system, network device or cloud appliance against a set of gates, reports each failure with remediation steps, and issues a PDF certificate when no gate is red."),
		para("It is self-contained (bundled Python, standard library only), needs no installation or administrator rights, and is read only on the target."),
		Paragraph("Gate results", H2),
		table((0.2, 0.8), ("Result", "Meaning"),
			("<b><font color='#15803D'>Pass</font></b>", "Requirement met."),
			("<b><font color='#B45309'>Warning</font></b>", "Does not block certification. Printed on the certificate."),
			("<b><font color='#B91C1C'>Red</font></b>", "Blocks certification."),
			("<b>N/A</b>", "Not applicable to this system.")),
		para("A gate that cannot be evaluated is red."),
		Paragraph("Test status", H2),
		para("Local checks were tested on Windows 11 and Ubuntu. Shared lists, Group Policy, remote Windows targets, network devices, Azure and the Foundry app were tested against simulated systems only. Validate each on a single test target first, using <b>REAL-TEST.md</b>.")]

	s += [PageBreak(), Paragraph("Installation", H1),
		part("Part one: operation", "Installation, running checks, results, remote systems and reporting. No administrator rights required."),
		Paragraph("Windows", H2),
		para("Extract <b>SystemReadiness-%s-windows-x64.zip</b> and run <b>System Readiness.cmd</b>. It also runs from a share or removable drive, and several computers can use one copy at once." % VERSION),
		Paragraph("Linux", H2),
		para("Use <b>linux-x64</b> or <b>linux-arm64</b>:"),
		code("Linux shell", "tar xzf SystemReadiness-%s-linux-x64.tar.gz" % VERSION, "cd SystemReadiness-%s-linux-x64" % VERSION, "./system-readiness.sh"),
		para("With a desktop session the graphical interface opens. Without one it runs interactively in the terminal. <font face='Courier'>--guide</font> forces the terminal mode. Root is not required; findings that need root are reported as such."),
		para("Advisory data and remediation commands are provided for Red Hat and derivatives, Debian, Ubuntu, Amazon Linux, Fedora and SUSE."),
		picture("terminal.png", "Terminal mode. Enter advances, q quits.", WIDTH * 0.72),
		para("<b>Test mode:</b> <b>Try a Simulation.cmd</b> or <font face='Courier'>--simulate FILE</font> evaluates a scenario file in place of the local system. The window shows a yellow banner.")]

	s += [PageBreak(), Paragraph("Running checks", H1)]
	s += steps("Answer any questions shown at the top. \"Internet facing\" means reachable from the internet. An unanswered question counts as failed.",
		"Select <b>Run checks</b>.",
		"If no gate is red, select <b>Save certificate</b>.")
	s += [picture("start.png", "Main window.", WIDTH * 0.84),
		note("A CVE list older than 7 days turns the Known CVEs gate red, even on a fully patched system. Update or reload the list first."), PageBreak(), Paragraph("Remediation", H2),
		para("<b>How to fix it</b> shows why the gate matters, what was found, the ordered fix steps and reference links. Steps marked <b>(admin)</b> require administrator rights. <b>Copy steps</b> copies one gate's steps. <b>Save fix list</b> writes all of them to a PDF."),
		picture("fix-steps.png", "Remediation view.", WIDTH * 0.82),
		para("Prioritize findings marked <b>exploited</b> (known active exploitation). Rerun the checks to verify a fix.")]

	s += [PageBreak(), Paragraph("Standard gates", H1),
		para("The standard set is a draft built on common tools. Every gate can be changed, disabled or removed (see Gate configuration)."),
		table((0.21, 0.13, 0.66), ("Gate", "If it fails", "Criteria"),
			("<b>CrowdStrike agent</b>", "Red", "Installed and running."),
			("<b>System updates</b>", "Red", "Security updates installed, no restart pending, OS release still supported."),
			("<b>Known CVEs</b>", "Red", "No known CVEs in installed software."),
			("<b>Cloudflare</b>", "Red", "Internet facing servers are behind Cloudflare. Not evaluated on workstations."),
			("<b>Zscaler agent</b>", "Red", "Client Connector installed. Installed but stopped is a warning."),
			("<b>Tanium agent</b>", "Red", "Client installed. Installed but stopped is a warning."),
			("<b>Cribl agent</b>", "Warning", "Installed and running.")),
		para("Workstation or server role is detected automatically. When in doubt the role is server, which receives more checks."),
		note("A stopped Zscaler or Tanium client is only a warning, so the system can still be certified. A stopped CrowdStrike sensor is red."), Paragraph("CVE data", H2),
		para("Windows software and network devices are matched locally against data from nvd.nist.gov and www.cisa.gov. Linux uses the distribution's advisories. The software inventory is not transmitted."),
		Paragraph("Coverage limits", H2)]
	s += bullets("Software copied into place without an installer.",
		"Unrecognized programs are not matched. They are named in a warning for manual review.",
		"Linux containers, snap, flatpak and manually unpacked software.",
		"Undisclosed vulnerabilities. A result reflects the time of the check.")

	s += [PageBreak(), Paragraph("Certificates and history", H1),
		para("The certificate records the system name, date, operator's user name, passed gates and warnings."),
		picture("certificate.png", "Certificate.", WIDTH * 0.8),
		PageBreak(), Paragraph("Past checks", H2),
		para("Every run is stored in the <b>history</b> folder as a base64 string containing the results and certificate. Open <b>Past checks</b> to review a run or reissue its certificate. <b>Open from: Copied text</b> or <b>File</b> loads a run from elsewhere. To migrate, copy the folder."),
		note("History files are base64, which is not encryption. Anyone with the string can read the findings. Restrict access accordingly."),
		picture("past-checks.png", "Past checks.", WIDTH * 0.85)]

	s += [PageBreak(), Paragraph("Remote systems", H1),
		para("Select <b>Another system</b>, enter a host name or IP address, select <b>Connect</b>, then <b>Run checks</b>. Linux targets are reached over SSH and Windows targets over PowerShell remoting. Nothing is copied to the target."),
		picture("another-system.png", "Remote target selection.", WIDTH * 0.72),
		code("Windows Command Prompt", r'"System Readiness.cmd" --remote <host> --user <name>'), code("Linux shell", "./system-readiness.sh --remote <user>@<host>:<port>")]
	s += bullets("A blank user name uses the current identity.",
		"Passwords are handled by SSH or Windows and are not stored.",
		"Verify an SSH host key fingerprint before accepting it. A changed key indicates a rebuilt host or interception; resolve it before continuing.",
		"A lost connection ends the run without a result.")

	s += [PageBreak(), Paragraph("System list and reports", H1),
		para("Each checked system is added to a list. Simulations are excluded. <b>Dashboard</b> shows readiness totals, distribution by block, kind or operating system, most frequent failing gates and the twelve week trend. Select a bar to list the systems behind it."),
		picture("dashboard.png", "Dashboard.", WIDTH * 0.78),
		para("<b>Couldn't be checked</b> means the system was unreachable on the last attempt. It is not a pass."),
		note("Systems with the same name and different addresses are listed separately, so one host reached by name and by IP address can appear twice. Remove the extra entry or use <font face='Courier'>--forget NAME</font>.")]
	s += [PageBreak(), Paragraph("List view", H2),
		para("<b>List</b> shows systems by name. Select an entry for its findings, a column header to sort, <b>Show all</b> to clear filters. <b>Put in a block</b> assigns the selected systems to a named group; name patterns in settings.ini can assign blocks automatically."),
		picture("dashboard-list.png", "List view.", WIDTH * 0.82),
		Paragraph("Export", H2),
		para("<b>Export reports</b> or <font face='Courier'>--export FOLDER</font> writes the files below. Existing files are replaced from the command line only with <font face='Courier'>--force</font>."),
		table((0.24, 0.76), ("File", "Contents"),
			("dashboard.html", "Charts and list on one offline web page."),
			("systems.csv", "One row per system. UTF-8 with BOM."),
			("findings.csv", "One row per finding, for ticket system import. UTF-8 with BOM."),
			("systems.md", "Markdown, including fix steps.")),
		note("In a scheduled export, add <font face='Courier'>--force</font>. Without it, existing report files are not replaced."), para("CSV columns are only added, never renamed. <font face='Courier'>--systems --json -</font> returns the list as JSON."),
		para("<b><font color='#B91C1C'>Confidential:</font></b> these files enumerate each system's weaknesses. The tool transmits them nowhere; access is governed by where you store them.")]

	# ------------------------------------------------------------ deployment
	s += [PageBreak(), Paragraph("Deployment", H1),
		part("Part two: deployment", "Shared lists, scheduled checks, network devices, Azure, Falcon integration and reference."),
		para("Each scope below is independent."),
		table((0.3, 0.42, 0.28), ("Scope", "Files and location", "Required role"),
			("<b>Single system</b>", "Extracted folder on the system, a USB drive or a share", "Standard user"),
			("<b>Remote checks</b>", "Folder on the operator's workstation; remote access enabled on targets", "Target system administrator"),
			("<b>Shared system list</b>", "Share, referenced in settings.ini", "File share administrator"),
			("<b>Scheduled checks, Windows</b>", "Folder on a share plus one Group Policy", "Domain administrator"),
			("<b>Network devices</b>", "Folder on a host with management access, plus devices.ini", "Network administrator"),
			("<b>Azure appliances</b>", "Read only Azure identity", "Azure administrator"),
			("<b>Falcon Fusion SOAR</b>", "Foundry app in the Falcon tenant; tool folder reachable by hosts", "Falcon administrator")),
		para("Before rollout, define the tool location, report destination, report readers, remediation owner and dashboard review schedule.")]

	s += [PageBreak(), Paragraph("Credentials and permissions", H1),
		para("A local check needs no sign-in. Do not put passwords or keys in the tool's files."),
		table((0.2, 0.42, 0.38), ("Target", "Requirement", "How credentials are supplied"),
			("<b>Remote Windows</b>", "Administrator account on the target and PowerShell remoting (on by default on most Windows Server; otherwise <font face='Courier'>Enable-PSRemoting</font>).", "Current Windows identity, or a user name followed by the Windows credential prompt."),
			("<b>Remote Linux</b>", "Account permitted to sign in over SSH.", "SSH password prompt or key."),
			("<b>Network device</b>", "Account or key that can view the full configuration and cannot change it.", "Prompt or environment variable. Held in memory only."),
			("<b>Azure</b>", "<b>Reader</b> role on the subscription.", "<font face='Courier'>az login</font>, or an app registration through environment variables."),
			("<b>Group Policy runs</b>", "Computer account rights on the tool and report shares.", "No password."),
			("<b>Foundry deployment</b>", "Falcon Administrator or App Developer, Real Time Responder - Administrator, Workflow Author.", "<font face='Courier'>foundry login</font>"),
			("<b>CVE download</b>", "HTTPS to nvd.nist.gov and www.cisa.gov.", "No account.")),
		code("PowerShell on a Windows target, as administrator, when remoting is off", "Enable-PSRemoting"),
		PageBreak(), Paragraph("Environment variables", H2),
		table((0.4, 0.6), ("Variable", "Use"),
			("READINESS_SECRET", "API key or API password"),
			("READINESS_COMMUNITY", "SNMP v2c community"),
			("READINESS_SNMP_AUTH", "SNMPv3 authentication password"),
			("READINESS_SNMP_PRIV", "SNMPv3 privacy password"),
			("AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET", "Azure app registration"),
			("AZURE_CLOUD", "public, usgov or china")),
		para("To set a secret for the current session without echoing it:"),
		code("PowerShell (enter the key as the password)", "$env:READINESS_SECRET = (Get-Credential key).GetNetworkCredential().Password"), code("Linux shell", "read -rs READINESS_SECRET; export READINESS_SECRET"),
		para("Per device names are set with <b>secret_env</b>, <b>community_env</b>, <b>snmp_auth_env</b> and <b>snmp_priv_env</b> in devices.ini. For scheduled runs, supply secrets through your organization's secret store, scoped to the run account.")]

	s += [PageBreak(), Paragraph("Unattended operation", H1),
		para("<font face='Courier'>--scheduled</font> runs without prompts, as directed by <b>settings.ini</b> in the tool folder. Lines starting with ; are inactive. Environment variables such as %COMPUTERNAME% expand in paths."),
		table((0.34, 0.66), ("Setting", "Purpose"),
			("[output] folder", "Report destination. Blank: the history folder, or the user's folder if that is read only."),
			("formats", "Any of base64, json, csv, certificate, fixlist."),
			("name", "File name without extension: {system} {date} {time} {result}."),
			("local_copy", "Also keep a copy in the history folder."),
			("keep_systems, systems_folder", "Enable and locate the system list."),
			("log_folder", "Location of errors.log."),
			("[run] gates, cve_list", "Use a shared gates.json or CVE list."),
			("download_cves", "Whether each Windows system downloads CVE data."),
			("max_delay_minutes", "Random start delay."),
			("min_hours_between", "Skip if the last run is newer. 0 always runs."),
			("[answers]", "gate.question = answer. Unanswered questions count as failed."),
			("[answers PATTERN]", "Overrides for matching system names. Later sections win."),
			("[blocks]", "name = name patterns or IP networks. First match wins.")),
		Paragraph("Linux cron", H2),
		para("Install the folder on each server, configure settings.ini with a mounted report share, and add to root's crontab:"),
		code("root crontab", "0 9 * * * /opt/system-readiness/system-readiness.sh --scheduled"),
		Paragraph("Shared system list", H2),
		para("Create a share, grant modify rights only to operators and report readers, set the path, and distribute the same settings.ini with every copy:"),
		code("settings.ini", "[output]", r"systems_folder = \\<server>\<share>")]

	s += [PageBreak(), Paragraph("Group Policy", H1),
		para("Full procedure, including a task XML, is in <b>gpo/README.md</b>."),
		Paragraph("Shares", H2),
		table((0.3, 0.7), ("Share", "Rights (share and NTFS)"),
			("Tool", "Domain Computers: Read. The task runs as SYSTEM, which authenticates as the computer account."),
			("Reports", "Domain Computers: add files, no read. Operators: Modify.")),
		note("Grant <b>Domain Computers</b>, not Domain Users. The task runs as SYSTEM, which reaches the shares as the computer account."), code("Command Prompt (run as administrator)", "icacls <path> /inheritance:r",
			'icacls <path> /grant "Administrators:(OI)(CI)F"',
			'icacls <path> /grant "SYSTEM:(OI)(CI)F"',
			r'icacls <path> /grant "<DOMAIN>\<operators>:(OI)(CI)M"',
			r'icacls <path> /grant "<DOMAIN>\Domain Computers:(WD,RA,S,X)"',
			'icacls <path> /grant "CREATOR OWNER:(OI)(CI)(IO)M"'),
		Paragraph("settings.ini", H2),
		code("settings.ini", "[output]", r"folder = \\<server>\<reports>", "formats = base64, json", "", "[run]", "download_cves = no", "max_delay_minutes = 60", "", "[answers]", "cloudflare.facing = no"),
		para("Internet facing servers need their own <b>[answers PATTERN]</b> section."),
		Paragraph("CVE updater", H2),
		para("Schedule this daily on one host with internet access and modify rights on the tool share. CVE data older than 7 days turns the Known CVEs gate red."),
		code("Command Prompt", r'"\\<server>\<tools>\SystemReadiness\System Readiness.cmd" --update-cves')]
	s += [PageBreak(), Paragraph("Scheduled task", H2),
		para("Computer Configuration, Preferences, Control Panel Settings, Scheduled Tasks. New, Scheduled Task (At least Windows 7)."),
		table((0.2, 0.8), ("Tab", "Setting"),
			("General", "Action: Update. Account: NT AUTHORITY\\System. Run with highest privileges."),
			("Triggers", "Daily."),
			("Actions", "\\\\&lt;server&gt;\\&lt;tools&gt;\\SystemReadiness\\Scheduled Run.cmd"),
			("Conditions", "Start only if a network is available. Clear the battery option."),
			("Settings", "Run as soon as possible after a missed start. Stop after 4 hours.")),
		code("Action: program or script", r'"\\<server>\<tools>\SystemReadiness\Scheduled Run.cmd"'),
		para("Link to a test OU first, refresh policy, and start the task manually."), code("Command Prompt on the test computer", "gpupdate /force"),
		note("<b>Last Run Result 1</b> in Task Scheduler means the system is blocked, not that the task failed. 2 means it could not run. Errors from SYSTEM runs go to SYSTEM's profile unless <b>log_folder</b> is set."), PageBreak(), Paragraph("Collecting results", H2),
		code("Command Prompt, in the tool folder", r'"System Readiness.cmd" --collect \\<server>\<reports> --to <folder> --max-age 7 --expected computers.txt'),
		para("This writes overview.html and overview.csv, worst first. <b>computers.txt</b> lists expected names, one per line, so hosts that never reported are shown. To add reports to the dashboard, use <b>Import reports</b> or <font face='Courier'>--add-reports FOLDER</font>."),
		picture("overview.png", "Overview report.", WIDTH * 0.9)]

	s += [PageBreak(), Paragraph("Network devices", H1),
		table((0.62, 0.18, 0.2), ("Make (kind)", "API", "SSH"),
			("Cisco IOS, IOS XE (cisco-ios), IOS XR (cisco-xr), ASA (cisco-asa)", "", "Yes"),
			("Cisco NX-OS, Arista EOS, Palo Alto PAN-OS, Fortinet FortiOS", "Yes", "Yes"),
			("Juniper Junos, Aruba AOS-CX and AOS-S, Check Point Gaia", "", "Yes"),
			("F5 BIG-IP, Cisco Meraki", "Yes", ""),
			("Other", "", "")),
		note("The first network device check downloads the full CVE list, about 300 MB. Allow for it on slow or metered links."), para("SNMP (v2c, or v3 with SHA and AES-128) supplements every make except Meraki. For other makes it is the only method and reads version and ports, so most gates stay red. API credentials are a key or a user name and password; F5 needs an administrator account to read the clock."),
		picture("network-device.png", "Network device results.", WIDTH * 0.56),
		para("Certificates on device APIs are usually self-signed. The tool shows the SHA-256 fingerprint and sends nothing until it is confirmed; verify it out of band. Set approved versions under <b>Edit gates</b>, <b>Network: approved version</b>.")]
	s += [PageBreak(), Paragraph("Batch checks", H2),
		para("Copy <b>devices.example.ini</b> to <b>devices.ini</b> with one section per device. Keys include host, kind, via (api, ssh, snmp, in order of preference), user, fingerprint or ca, and azure. Do not store passwords in it."),
		code("Command Prompt", '"System Readiness.cmd" --devices devices.ini', '"System Readiness.cmd" --device <host> --kind <kind> --user <name>'),
		para("Unreachable devices are listed at the end; the rest are still checked. CVE coverage is absent for Meraki and limited for Arista and Check Point; review vendor advisories for those."),
		Paragraph("Network gates", H2),
		table((0.3, 0.14, 0.56), ("Gate", "If it fails", "Criteria"),
			("<b>Approved version</b>", "Warning", "At or above the approved version."),
			("<b>Known CVEs</b>", "Red", "No known CVEs in the software."),
			("<b>Clock in sync</b>", "Red", "Synchronized to a time server."),
			("<b>Logs sent to a server</b>", "Red", "Remote logging configured."),
			("<b>Safe ways in</b>", "Red", "No telnet, plain HTTP or default SNMP community such as public. SNMP v2c with a custom community is a warning."),
			("<b>Central sign-in</b>", "Warning", "Centralized authentication configured."),
			("<b>Configuration saved</b>", "Red", "Running configuration persists across a reload."),
			("<b>Hardware and load</b>", "Red", "Power, fans and temperature healthy. High load is a warning."),
			("<b>Failover partner</b>", "Red", "Standby peer ready, where one exists."))]

	s += [PageBreak(), Paragraph("Azure appliances", H1),
		para("Adds the Azure side view of an appliance, plus Azure Firewall, VPN gateway and Application Gateway. Access is GET only, with the <b>Reader</b> role. Scale sets and Virtual WAN appliances are not read. AWS and Google Cloud appliances are checked by address only."),
		Paragraph("Interactive", H2),
		para("Sign in with <b>az login</b>, then select <b>Another system</b>, <b>Find in Azure</b>, or run the second command below."),
		code("Command Prompt", "az login", '"System Readiness.cmd" --find-azure azure-devices.ini'),
		Paragraph("Unattended", H2)]
	s += steps("In the Microsoft Entra admin center: <b>Entra ID</b>, <b>App registrations</b>, <b>New registration</b>.",
		"Record the <b>Directory (tenant) ID</b> and <b>Application (client) ID</b>.",
		"Under <b>Certificates &amp; secrets</b>, create a client secret. The value is shown once. Track its expiry.",
		"In the Azure portal: subscription, <b>Access control (IAM)</b>, <b>Add role assignment</b>, <b>Reader</b>, select the application.",
		"Set AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_CLIENT_SECRET on the host running the checks.")
	s += [Paragraph("Azure gates", H2),
		table((0.3, 0.14, 0.56), ("Gate", "If it fails", "Criteria"),
			("<b>Running and healthy</b>", "Red", "Running and reported healthy by Azure."),
			("<b>No open management</b>", "Red", "Management ports not open to the internet."),
			("<b>Traffic goes through it</b>", "Red", "IP forwarding on and routes lead to the appliance."),
			("<b>Survives a failure</b>", "Warning", "Survives the loss of one machine or zone."),
			("<b>Logs are kept</b>", "Red", "Azure services: diagnostic logs retained."),
			("<b>Protection turned on</b>", "Red", "Azure services: protection features enabled."))]

	s += [PageBreak(), Paragraph("CrowdStrike Foundry app", H1),
		para("Optional. Lets a Falcon Fusion SOAR workflow start a check on a host and read the result. Download <b>foundry-app.zip</b>. Built from CrowdStrike's published samples; not yet validated in a tenant."),
		para("Requirements: Real Time Response, a response policy that allows custom scripts, the Foundry CLI, and the tool on each host or on a share readable by Domain Computers."),
		note("A host with no working Falcon sensor never appears in these workflows. Those are the hosts that fail the CrowdStrike gate, so keep collecting the overview report as well."), para("Deploy and release from the foundry/app folder:"),
		code("From foundry/app", "foundry login", "foundry apps validate --no-prompt",
			'foundry apps deploy --no-prompt --change-type Major --change-log "<notes>"',
			"foundry apps list-deployments",
			'foundry apps release --change-type Major --deployment-id <id> --notes "<notes>" --no-prompt'),
		para("Install the app from the App catalog and test one host, allowing ten minutes for the checks. See the app's README for details.")]

	s += [PageBreak(), Paragraph("Gate configuration", H1),
		para("In <b>Edit gates</b>, set each gate's severity, enabled state and role (workstation, server or both), then <b>Save changes</b>. Reasons and fix steps are editable."),
		picture("edit-gates.png", "Gate editor.", WIDTH * 0.64),
		table((0.36, 0.64), ("Gate type", "Evaluates"),
			("Agent or service", "Service presence and state"),
			("Program or package", "Required or prohibited software"),
			("File or folder", "Path existence"),
			("Local network port", "Port state"),
			("Windows registry value", "Registry setting"),
			("Network devices and Azure", "Device or resource state"),
			("Question to the person", "Operator's yes or no answer")),
		para("Settings are stored in <b>gates.json</b>; copy it to other systems to apply the same policy. <b>Back to the standard gates</b> resets it."), note("An existing gates.json does not pick up new standard gates after an upgrade. Add them by hand, or use <b>Back to the standard gates</b>, which discards your changes.")]

	s += [PageBreak(), Paragraph("Command line reference", H1),
		table((0.4, 0.6), ("Option", "Function"),
			("--cli, --guide", "Terminal output for scripts; step by step terminal mode"),
			("--json FILE | -", "Full result as JSON (with --cli)"),
			("--certificate PATH", "Write the certificate on pass (with --cli)"),
			("--answer GATE.KEY=VALUE", "Answer a gate question"),
			("--no-save", "Keep no history for this run"),
			("--open FILE", "Open a saved check"),
			("--settings FILE, --config FILE", "Alternate settings.ini or gates.json"),
			("--scheduled [--now]", "Unattended run; --now skips delay and interval"),
			("--remote HOST [--user NAME]", "Check a remote system"),
			("--device HOST --kind MAKE [--via WAYS]", "Check a network device"),
			("--fingerprint SHA256, --azure ID", "Trusted API certificate; Azure resource"),
			("--devices FILE, --find-azure FILE", "Batch check; discover Azure appliances"),
			("--collect FOLDER --to FOLDER", "Overview of reports"),
			("--expected FILE, --max-age DAYS", "Expected hosts; staleness threshold"),
			("--systems, --export FOLDER", "Show or export the system list"),
			("--add-reports FOLDER, --forget NAME", "Import checks; remove a system"),
			("--force", "Replace existing files"),
			("--update-cves, --import-cves FILE", "Download or load CVE data"),
			("--simulate FILE", "Evaluate a scenario file")),
		para("Exit codes: <b>0</b> passed, <b>1</b> blocked, <b>2</b> could not run. For --systems, 0 means every system passed."),
		PageBreak(), Paragraph("JSON result", H2),
		para("<b>format</b> is system-readiness-result, version 1. Fields are only added within a version."),
		table((0.4, 0.6), ("Field", "Contents"),
			("status, exit_code", "passed, blocked or error; 0, 1 or 2"),
			("system, os, role, time, via", "Target, time and access method (empty when local)"),
			("blocked, warned", "Gate names"),
			("gates", "id, status (pass, warning, red, na), summary, findings with fix and links"),
			("error", "Reason, when status is error"))]

	s += [PageBreak(), Paragraph("Troubleshooting and maintenance", H1),
		table((0.38, 0.62), ("Symptom", "Resolution"),
			("SmartScreen blocks the download", "Verify the source and the .sha256 value, set Unblock in the zip's Properties, and extract again."),
			("Updates gate cannot be evaluated", "Run Check for updates in Windows Update, then rerun."),
			("CVE download fails", "Allow nvd.nist.gov and www.cisa.gov, or transfer the list offline."),
			("Remote connection refused", "Verify the name, account and remoting configuration. Use the computer name for Windows targets."),
			("No Group Policy reports", "Check share permissions, the task's Last Run Result, and C:\\ProgramData\\SystemReadiness (last.json; undelivered reports in waiting)."),
			("Errors", "errors.log in %APPDATA%\\SystemReadiness\\logs or ~/.config/SystemReadiness/logs. For SYSTEM runs, set log_folder.")),
		Paragraph("Offline CVE transfer", H2),
		para("On a connected system select <b>Update CVE list</b>. Copy <b>data/cve.db</b> to the offline system and select <b>Load CVE list</b>. Repeat weekly."),
		Paragraph("Maintenance", H2),
		table((0.2, 0.8), ("When", "Task"),
			("Weekly", "Review new red and unreachable systems. Assign fix lists."),
			("Monthly", "Reconcile the list against inventory. Confirm CVE data is updating."),
			("Upgrade", "Extract beside the old version, copy settings.ini, gates.json, devices.ini, history and systems, test, then switch."),
			("Staff departure", "Remove share rights, rotate passwords and keys they held, check secret expiry.")),
		Paragraph("Removal and data locations", H2),
		para("Delete the tool folder. Logs and any data that could not be written there are in %APPDATA%\\SystemReadiness or ~/.config/SystemReadiness."),
		para("The Cloudflare gate may contact the server's public name, after asking."),
		para("This product uses data from the NVD API but is not endorsed or certified by the NVD. Product names belong to their owners; this tool is not made or endorsed by them.")]
	s += [PageBreak(), Paragraph("Index", H1), *indexPages()]
	return s


def main():
	# three rounds: find the pages, make room for the contents, then settle the numbers
	for _ in range(3):
		doc = Guide(str(OUT), pagesize=letter, leftMargin=54, rightMargin=54, topMargin=54, bottomMargin=54, title="System Readiness: user guide", author="", subject="How to use the tool, what it checks and how it works", invariant=1)
		frame = Frame(54, 54, WIDTH, letter[1] - 108, 0, 0, 0, 0)
		doc.addPageTemplates([PageTemplate("cover", [frame], onPage=cover), PageTemplate("page", [frame], onPage=footer)])
		doc.build(story())
		Guide.found = {"toc": doc.toc, "index": doc.terms}
	print(OUT.name)
	return 0


if __name__ == "__main__":
	import crash_log
	sys.exit(crash_log.run("SystemReadiness", main))
