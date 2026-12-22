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


def part(title, text):
	"""The first words of a part, in a quiet box."""
	return Table([[Paragraph("<b>%s</b><br/>%s" % (title, text), BODY)]], colWidths=[WIDTH], spaceAfter=10, style=TableStyle([
		("BACKGROUND", (0, 0), (-1, -1), SOFT), ("LINEBEFORE", (0, 0), (0, -1), 4, NAVY), ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 12), ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]))


class Guide(BaseDocTemplate):
	"""Remembers on which page every chapter starts, so the first page can say so."""
	pages = {}

	def afterFlowable(self, flowable):
		if getattr(flowable, "style", None) is H1:
			title = flowable.getPlainText()
			self.pages[title] = self.page
			self.canv.bookmarkPage(title)
			self.canv.addOutlineEntry(title, title)


def at(title):
	return "%s, <a href='#%s' color='#1D4ED8'>page %s</a>" % (title, title, Guide.pages.get(title, "00"))


def story():
	s = [NextPageTemplate("page"), PageBreak()]
	# ------------------------------------------------------------ welcome
	s += [Paragraph("Welcome", H1),
		para("This tool gives a computer a check-up before it goes to work. It looks at a short list of things, tells you what it found, and explains how to fix what isn't right. When everything important is in order, it writes a certificate."),
		para("<b>You can't break anything with it.</b> It only looks. It doesn't install, change or remove anything on the computer you check."),
		para("Each thing on the list is called a <b>gate</b>. Every gate ends in one of these ways:"),
		table((0.2, 0.8), ("Result", "What it means"),
			("<b><font color='#15803D'>Pass</font></b>", "All good. Nothing to do."),
			("<b><font color='#B45309'>Warning</font></b>", "Worth fixing when you can. You still get the certificate, and the warning is printed on it."),
			("<b><font color='#B91C1C'>Red</font></b>", "This needs fixing first. There's no certificate until it's done. The tool shows you the steps."),
			("<b>N/A</b>", "This gate isn't meant for this kind of computer. That's fine.")),
		para("If the tool can't check something, it counts that as red. It would rather ask you to look twice than tell you something is fine when it doesn't know."),
		Paragraph("Where do I start?", H2),
		table((0.5, 0.5), ("I want to...", "Go to"),
			("Check the computer in front of me", at("Check a Windows computer") + "<br/>" + at("Check a Linux computer")),
			("Understand a red gate and fix it", at("Something is red")),
			("Check a computer somewhere else", at("Check another computer")),
			("See how all our computers are doing", at("See them all at once")),
			("Know where names and passwords are needed", at("Where a sign-in is needed")),
			("Set it up for the whole organization", at("What goes where"))),
		para("New here? Read as far as \"Your certificate\". That's all most people need. Part two is for the person who sets it up for everybody.")]

	# ------------------------------------------------------------ part one
	s += [PageBreak(), Paragraph("Check a Windows computer", H1),
		part("Part one: using it", "Set aside ten minutes for the first time. You don't have to install anything or be an administrator.")]
	s += steps("Get the file that ends in <b>windows-x64.zip</b>. Right-click it, choose <b>Extract All</b>, and pick a place you'll find again, such as Documents.",
		"Open the new folder and double-click <b>System Readiness.cmd</b>. A window opens.",
		"Is there a question at the top? Answer it. \"Internet facing\" means that people out on the internet can reach this computer, like a website. Not sure? Ask the people who look after your network. It's better to ask than to guess.",
		"Press <b>Run checks</b>. This can take a few minutes. You can keep working.",
		"Everything in order? Press <b>Save certificate</b>. Something red? That's what the next page is for.")
	s += [Spacer(1, 6), picture("start.png", "Rest the mouse on almost anything and a short explanation appears.", WIDTH * 0.84),
		para("<b>Want to try it first?</b> Double-click <b>Try a Simulation.cmd</b>. It shows a made-up computer with plenty of problems, so you can press every button without checking anything real. A yellow bar reminds you that it's practice.")]

	s += [PageBreak(), Paragraph("Something is red", H1),
		para("That's all right. Finding it is the whole point. Every red gate and every warning tells you three things: why it matters, what was found, and how to fix it."),
		picture("fix-steps.png", "The steps are in order. Links for more help are at the end.", WIDTH * 0.82)]
	s += steps("Press <b>How to fix it</b> on the gate, and follow the steps from the top.",
		"A step says <b>(admin)</b>? It needs someone with administrator rights. If that isn't you, press <b>Save fix list</b> and send them that file. It has everything they need.",
		"When it's fixed, press <b>Run checks</b> again.")
	s += [para("More than one red gate? Start with anything marked <b>exploited</b>. Those are the ones being used by attackers today. After that, the order doesn't matter."),
		para("<b>Copy steps</b> copies the steps of one gate, so you can paste them into an email or a ticket.")]

	s += [PageBreak(), Paragraph("Check a Linux computer", H1),
		para("Use the file that ends in <b>linux-x64.tar.gz</b>. For computers with an ARM processor, such as AWS Graviton, use <b>linux-arm64.tar.gz</b>. Open a terminal where the file is and type these three lines, one at a time:"),
		code("tar xzf SystemReadiness-%s-linux-x64.tar.gz\ncd SystemReadiness-%s-linux-x64\n./system-readiness.sh" % (VERSION, VERSION)),
		para("Is there a screen with a desktop? You get the same window as on Windows. On a server without one, the tool talks you through it in the terminal. It asks a question, waits for your answer, and shows one problem at a time."),
		picture("terminal.png", "A made-up server. Press Enter for the next problem, or q to stop.", WIDTH * 0.72)]
	s += bullets("Prefer to be talked through it, even with a desktop? Type <font face='Courier'>./system-readiness.sh --guide</font>",
		"You don't need to be root, the Linux administrator. A few things can only be seen by root. If that's so, the tool tells you.",
		"It knows Red Hat and its relatives, Debian, Ubuntu, Amazon Linux, Fedora and SUSE, and gives you the right commands for each.")

	s += [PageBreak(), Paragraph("What it looks at", H1),
		para("A suite of common tools was selected as a draft. If you use something else, the list can be changed. See \"Change the gates\" in part two."),
		table((0.21, 0.13, 0.66), ("Gate", "If it isn't right", "What it asks"),
			("<b>CrowdStrike agent</b>", "Red", "Is the security program that watches for attacks installed, and is it running?"),
			("<b>System updates</b>", "Red", "Are the security updates installed? Is it still waiting for a restart? Does its maker still support this version?"),
			("<b>Known CVEs</b>", "Red", "Does a program on it have a security problem that's publicly known? A CVE is the number such a problem gets."),
			("<b>Cloudflare</b>", "Red", "Servers only. If people on the internet can reach it, is Cloudflare standing in front of it as protection?"),
			("<b>Zscaler agent</b>", "Red", "Is the program that makes web traffic safer installed? If it's there but not running, that's a warning."),
			("<b>Tanium agent</b>", "Red", "Is the program that IT manages computers with installed? If it's there but not running, that's a warning."),
			("<b>Cribl agent</b>", "Warning", "Is the program that sends on the logs installed and running?")),
		para("The tool sees by itself whether it's on a workstation, somebody's own computer, or a server. A workstation skips the Cloudflare gate."),
		Paragraph("What it can't see", H2)]
	s += bullets("Programs that were copied into a folder and never installed.",
		"Programs it doesn't recognize. It gives you their names in a warning, so you can look at them yourself.",
		"On Linux: programs inside containers, snap or flatpak, or unpacked by hand.",
		"Problems nobody has found yet. A pass means it's ready today. Check again next month.")

	s += [PageBreak(), Paragraph("Your certificate", H1), para("Nothing red? Then press <b>Save certificate</b>. You get a PDF with the name of the computer, the date, who ran the checks, and every gate that passed. Warnings are printed on it too, so nobody is surprised later."),
		picture("certificate.png", "A certificate for a made-up computer.", WIDTH * 0.8)]

	s += [PageBreak(), Paragraph("Find an earlier check", H1),
		para("You don't have to save anything yourself. The tool keeps every check it does. Click <b>Past checks</b> at the top of the window to go back to one, or to save its certificate again."),
		picture("past-checks.png", "Click a line on the left to see that check on the right.", WIDTH * 0.85)]
	s += bullets("Did somebody send you a check? Use the buttons next to <b>Open from</b>: <b>Copied text</b> if you copied it from a message, <b>File</b> if you saved it.",
		"The checks are in the folder named <b>history</b>, beside the tool. Moving to a new computer? Take that folder along.",
		"<b>Please keep these files to yourself and the people who need them.</b> They list what's wrong with a computer. The text looks scrambled, but anyone can open it with this tool.")

	s += [PageBreak(), Paragraph("Check another computer", H1),
		para("You can check a computer without walking over to it. Click <b>Another system</b> at the top right, type its name, and press <b>Connect</b>. Then press <b>Run checks</b>, the same as always."),
		picture("another-system.png", "Pick what it is and type its name. Rest the mouse on a field for help.", WIDTH * 0.72)]
	s += bullets("Leave the user name empty to go in as yourself. If that isn't allowed, type an account that may sign in there.",
		"You may be asked for a password. The tool doesn't write it down anywhere.",
		"The first time, a Linux computer may ask whether you trust its key. That's its way to prove who it is. Ask its owner what the key should be. If the tool says a key has <b>changed</b>, stop and ask.",
		"It doesn't connect? The other computer has to be set up to allow visitors. \"Where a sign-in is needed\" in part two says what that takes.",
		"Nothing is copied to the other computer, and nothing stays behind.")

	s += [PageBreak(), Paragraph("See them all at once", H1),
		para("Every computer you check is added to a list by itself. Click <b>Dashboard</b> to see how they're all doing."),
		picture("dashboard.png", "Thirty made-up systems. Click a bar to see the ones behind it.", WIDTH * 0.78)]
	s += bullets("<b>The big numbers</b> say how many are ready and how many need attention.",
		"<b>Where they are</b> shows which group has the trouble.",
		"<b>What fails most</b> shows what to fix first. The top one helps the most computers.",
		"<b>Couldn't be checked</b> means the tool couldn't reach it last time. Don't read that as a pass.")
	s += [PageBreak(), Paragraph("Work with the list", H1),
		para("Click <b>List</b> to see the names. Click a name to see what's wrong with it. Click the top of a column to sort. <b>Show all</b> brings everything back."),
		picture("dashboard-list.png", "Only the databases. Everything about the one you clicked is on the right.", WIDTH * 0.82),
		Paragraph("Put them in groups", H2),
		para("Groups are called <b>blocks</b>, such as Web servers or Branch office. Click the systems you want, holding down Ctrl for more than one, and press <b>Put in a block</b>. Type a name, and that's it."),
		Paragraph("Share a report", H2),
		para("Press <b>Export reports</b> and pick a folder. You get four files:"),
		table((0.24, 0.76), ("File", "Good for"),
			("dashboard.html", "Showing somebody. It opens in any web browser."),
			("systems.csv", "Excel. One line for each system."),
			("findings.csv", "Excel or a ticket system. One line for each problem."),
			("systems.md", "A wiki page.")),
		para("<b><font color='#B91C1C'>Please treat this as confidential.</font></b> The list says what's wrong with each of your computers. That's useful to you, and just as useful to someone who wants to get in. Send it only to people who need it. The tool itself doesn't send it to anyone.")]

	# ------------------------------------------------------------ part two
	s += [PageBreak(), Paragraph("What goes where", H1),
		part("Part two: setting it up for everybody", "This part is for the person who gets it going. You'll need help from whoever looks after your servers and accounts. Take it one step at a time. Each step is useful by itself, and you can stop after any of them."),
		table((0.05, 0.25, 0.4, 0.3), ("", "What you want", "What goes where", "Who can help"),
			("1", "<b>Check one computer at a time</b>", "The unzipped folder, on that computer. Or on a USB stick or shared folder that everybody can open.", "Nobody needed"),
			("2", "<b>Check others from your desk</b>", "The folder on your own computer. Nothing on the others, but they have to allow you in.", "Whoever manages those computers"),
			("3", "<b>One list for the team</b>", "A shared folder for the list. Its address goes in <b>settings.ini</b>.", "Whoever manages shared folders"),
			("4", "<b>Every Windows computer, every day</b>", "The folder on a server, plus one rule in Group Policy. Nothing on the computers themselves.", "The Windows domain administrator"),
			("5", "<b>Switches, routers, firewalls</b>", "The folder on one computer that can reach them, with a list of the devices.", "The network team"),
			("6", "<b>Firewalls in Azure</b>", "Nothing in Azure. Only a sign-in that may look.", "The Azure administrator"),
			("7", "<b>CrowdStrike workflows</b>", "The Foundry app in your Falcon account, and the folder where the computers can reach it.", "The Falcon administrator")),
		para("<b>settings.ini</b> is a small text file in the tool's folder. Open it with Notepad. It explains every line. A line that starts with ; is switched off."),
		Paragraph("Please start small", H2),
		para("This is an early version. Checking one Windows 11 or Ubuntu computer was tried for real. Everything from step 3 on, and reaching a second Windows computer, was only tried on made-up systems so far. So begin with one test computer or device each time. <b>REAL-TEST.md</b> is a list you can tick off as you go."),
		Paragraph("Write these down first", H2),
		table((0.6, 0.4), ("Question", "Your answer"),
			("Where does the tool's folder live?", "&nbsp;"), ("Where do the reports go?", "&nbsp;"), ("Who may read the reports?", "&nbsp;"), ("Who fixes what's red?", "&nbsp;"), ("Who looks at the dashboard, and on which day?", "&nbsp;"))]

	s += [PageBreak(), Paragraph("Where a sign-in is needed", H1),
		para("Checking the computer in front of you needs no sign-in at all. The rest does, because those systems shouldn't answer to just anybody."),
		para("<b>One rule for all of them: never type a password or key into one of the tool's files.</b> Let the tool ask you, or use the way in the table."),
		table((0.2, 0.42, 0.38), ("To check", "What you need", "Where it goes"),
			("<b>This computer</b>", "Nothing", "Nowhere"),
			("<b>A Windows computer somewhere else</b>", "An account that's an administrator there. PowerShell remoting has to be on. On most Windows servers it is. On others its administrator runs <font face='Courier'>Enable-PSRemoting</font>.", "Your own Windows sign-in is used. Or type another account under <b>User name there</b>, and Windows asks for its password."),
			("<b>A Linux computer somewhere else</b>", "An account that may sign in with SSH, the usual way into Linux.", "Type the account under <b>User name there</b>. You're asked for the password, or your SSH key is used."),
			("<b>A switch, router or firewall</b>", "An account or key that may look at all settings, but not change them. The network team makes it.", "Type the account in the window. The tool asks for the password or key and forgets it when you close it."),
			("<b>Something in Azure</b>", "The role named <b>Reader</b>. The steps: " + at("Firewalls and gateways in Azure"), "Your own Azure sign-in, or three values for a run without a person."),
			("<b>Every computer, by Group Policy</b>", "No password. Each computer uses its own account. That account needs to be let into two shared folders.", "In the rights of those two folders: " + at("Every Windows computer, every day")),
			("<b>CrowdStrike workflows</b>", "A Falcon account with the roles Falcon Administrator or App Developer, Real Time Responder - Administrator, and Workflow Author.", "In the Foundry command line, with <font face='Courier'>foundry login</font>. Not in this tool."),
			("<b>The list of known problems</b>", "No account. The computer needs to reach nvd.nist.gov and www.cisa.gov.", "If a firewall is in the way, ask for those two addresses.")),
		PageBreak(), Paragraph("When nobody is there to type a password", H2),
		para("A check that runs at night can't ask you. Then the password or key goes in an <b>environment variable</b>: a named note that Windows or Linux holds for a program. The names are at the top of <b>devices.example.ini</b>. To set one for the window you have open, without showing it on the screen, and then start the checks:"),
		code("Windows PowerShell (type the key as the password):\n$env:READINESS_SECRET = (Get-Credential key).GetNetworkCredential().Password\n& \".\\System Readiness.cmd\" --devices devices.ini\n\nLinux:\nread -rs READINESS_SECRET; export READINESS_SECRET\n./system-readiness.sh --devices devices.ini"),
		para("Do your devices have different keys? Give each one a name of its own with <b>secret_env</b>, as the examples in devices.example.ini show. The note is gone when you close the window. For a run every night, ask your administrator how your organization keeps such secrets, and set it only for the account that does the run.")]

	s += [Spacer(1, 10), Paragraph("One list for the team", H1),
		para("Without this step, everybody has a list of their own. With it, everybody sees the same dashboard.")]
	s += steps("Make a shared folder. Let in only the people who check systems or need to see the results. They need to be able to change files there.",
		"Open <b>settings.ini</b> in the tool's folder with Notepad and fill in the address of that folder:")
	s += [code("systems_folder = \\\\server\\ReadinessList")]
	s += [para("Save the file, and use the same settings.ini in everybody's copy of the tool. The names under <b>[blocks]</b> in that file can sort your systems into groups by themselves:"),
		code("[blocks]\nWeb servers = web*, www*\nBranch office = 10.20.0.0/16, br-*"),
		PageBreak(), Paragraph("Every Windows computer, every day", H1),
		para("Group Policy is how Windows administrators give many computers the same instruction. Here the instruction is: once a day, open the tool from the server, check yourself, and leave a report. Hand this page to your domain administrator. The exact commands and settings are in <b>gpo/README.md</b>.")]
	s += steps("<b>Make two shared folders on a server.</b> One for the tool, which the computers may only read. One for the reports, where they may add a report but not read the others.",
		"<b>Let the computers in.</b> At night nobody is signed in, so the computers use their own accounts. Give the group <b>Domain Computers</b> rights on both folders. Domain Users isn't enough.",
		"<b>Put the unzipped folder in the first share.</b>",
		"<b>Open settings.ini there</b> and say where the reports go. Answer the question about the internet as well, because nobody is there to ask:")
	s += [code("[output]\nfolder = \\\\server\\ReadinessReports\nformats = base64, json\n\n[run]\ndownload_cves = no\nmax_delay_minutes = 60\n\n[answers]\ncloudflare.facing = no")]
	s += [Paragraph(line, STEP, bulletText="%d." % number) for number, line in enumerate((
		"<b>Pick one computer to fetch the list of known problems every day,</b> so the others don't have to. It needs the internet, and an account that may change files in the tool's folder. Without this, the Known CVEs gate turns red after a week.",
		"<b>Make the policy.</b> It starts <b>Scheduled Run.cmd</b> from the share once a day. Give it to one small test group first.",
		"<b>Look at the reports the next day.</b> In the tool, open <b>Dashboard</b>, press <b>Import reports</b>, and pick the reports folder."), 5)]
	s += [para("Do some servers face the internet? They need their own answers. settings.ini has an example under <b>[answers WEB*]</b>."),
		Paragraph("Which computers never answered?", H2),
		para("A computer that never sends a report is the one to look at first. Put the names you expect in a text file, one on each line, and ask for an overview:"),
		code("runtime\\python.exe tools\\readiness.py --collect \\\\server\\ReadinessReports \\\n    --to C:\\Reports --max-age 7 --expected computers.txt"),
		picture("overview.png", "The ones that need you are at the top. The first one never sent a report.", WIDTH * 0.9),
		Paragraph("Linux servers", H2),
		para("Put the unpacked folder on each server, for example in /opt/system-readiness, and fill in settings.ini the same way. Then the administrator adds one line to root's crontab, the Linux timetable:"),
		code("0 9 * * * /opt/system-readiness/system-readiness.sh --scheduled")]

	s += [PageBreak(), Paragraph("Switches, routers and firewalls", H1),
		para("These quietly do their work for years, and that makes them easy to forget. The tool can check them too. Click <b>Another system</b>, pick the make, and type the address."),
		table((0.12, 0.46, 0.42), ("Way in", "For these makes", "What to ask the network team for"),
			("<b>SSH</b>", "Cisco IOS, IOS XE, NX-OS, IOS XR and ASA, Juniper, Arista, Palo Alto, Fortinet, Aruba, Check Point", "A user name and password that may see the whole configuration"),
			("<b>API</b>", "Fortinet, Meraki", "An API key"),
			("<b>API</b>", "Palo Alto", "An API key, or a user name and password"),
			("<b>API</b>", "Arista, Cisco Nexus, F5", "A user name and password. On F5 it has to be an administrator to read the clock."),
			("<b>SNMP</b>", "Any make", "A version 3 user with its passwords. It tells very little, so use it only when there's no other way.")),
		picture("network-device.png", "A made-up switch with several problems.", WIDTH * 0.56)]
	s += bullets("<b>It only asks questions.</b> It never changes a setting on the device.",
		"The tool may show you a long row of letters and numbers, a <b>fingerprint</b>, and ask whether you trust the device. Ask the network team to compare it. Only say yes when it's the same.",
		"One thing to fill in first: which software versions you approve. Click <b>Edit gates</b>, then <b>Network: approved version</b>. Until then it's a warning.")
	s += [PageBreak(), Paragraph("All of them in one go", H2)]
	s += steps("Make a copy of <b>devices.example.ini</b> and name it <b>devices.ini</b>.",
		"Open it with Notepad. Give every device its own few lines, like the examples. Leave the passwords out.",
		"Open the tool's folder in File Explorer. Click in the address bar, type <b>cmd</b> and press Enter. In the window that opens, type:")
	s += [code("\"System Readiness.cmd\" --devices devices.ini"),
		para("It asks for the passwords and keys it needs, device by device. A network device that can't be reached is named at the end, and the others are still checked."),
		Paragraph("What it asks a network device", H2),
		table((0.3, 0.14, 0.56), ("Gate", "If it isn't right", "What it asks"),
			("<b>Approved version</b>", "Warning", "Does it run a version you approved, or a newer one?"),
			("<b>Known CVEs</b>", "Red", "Does its software have a publicly known security problem?"),
			("<b>Clock in sync</b>", "Red", "Does its clock follow a time server?"),
			("<b>Logs sent to a server</b>", "Red", "Does it keep its diary somewhere safe?"),
			("<b>Safe ways in</b>", "Red", "Are the old, unprotected ways in switched off?"),
			("<b>Central sign-in</b>", "Warning", "Do people sign in with their own account, not one that only exists there?"),
			("<b>Configuration saved</b>", "Red", "Would it come back the same after a power cut?"),
			("<b>Hardware and load</b>", "Red", "Are the power supplies, fans and temperatures fine?"),
			("<b>Failover partner</b>", "Red", "If it has a stand-in, is that one ready to take over?"))]

	s += [PageBreak(), Paragraph("Firewalls and gateways in Azure", H1),
		para("Something in the cloud can be fine by itself while a door next to it is open. The tool can look at that side as well. It needs a sign-in with the role <b>Reader</b>, which may look and can't change anything."),
		Paragraph("If you do it yourself", H2)]
	s += steps("Ask your Azure administrator for the role <b>Reader</b> on the subscription.",
		"Install the Azure command line, open a command window and type <font face='Courier'>az login</font>. Your web browser opens and you sign in.",
		"In the tool, click <b>Another system</b>, then <b>Find in Azure</b>. It makes a list of what it finds.")
	s += [Paragraph("If it should run without a person", H2), para("Your Azure administrator makes an account for the tool:")]
	s += steps("In the Microsoft Entra admin center: <b>Entra ID</b>, <b>App registrations</b>, <b>New registration</b>. Give it a name such as system-readiness.",
		"On its overview page, copy the <b>Directory (tenant) ID</b> and the <b>Application (client) ID</b>.",
		"Under <b>Certificates &amp; secrets</b>, make a <b>New client secret</b>. Copy its value right away. It's only shown once. Write down the day it runs out.",
		"In the Azure portal, open the subscription, then <b>Access control (IAM)</b>, <b>Add role assignment</b>. Pick <b>Reader</b> and the name from step 1.",
		"On the computer that does the checks, put the three values in the environment variables <b>AZURE_TENANT_ID</b>, <b>AZURE_CLIENT_ID</b> and <b>AZURE_CLIENT_SECRET</b>.")
	s += [Paragraph("What it asks in Azure", H2),
		table((0.3, 0.14, 0.56), ("Gate", "If it isn't right", "What it asks"),
			("<b>Running and healthy</b>", "Red", "Is it switched on, and does Azure say it's well?"),
			("<b>No open management</b>", "Red", "Can the whole internet reach the page where it's managed?"),
			("<b>Traffic goes through it</b>", "Red", "Does the traffic really go through it?"),
			("<b>Survives a failure</b>", "Warning", "Is there a second one if this one stops?"),
			("<b>Logs are kept</b>", "Red", "For Azure's own services: are the logs kept somewhere?"),
			("<b>Protection turned on</b>", "Red", "For Azure's own services: is the protection you pay for switched on?")),
		para("Firewalls in AWS or Google Cloud can be checked by their address, like any other firewall.")]

	s += [PageBreak(), Paragraph("CrowdStrike workflows", H1),
		para("This one is optional. If you use Falcon Fusion SOAR, CrowdStrike can start a check on a computer and read the result, for example to open a ticket by itself. The app is a separate download that ends in <b>foundry-app.zip</b>. This page is for your Falcon administrator.")]
	s += steps("<b>Put the tool where the computers can reach it:</b> on each one, or on a share that Domain Computers may read.",
		"<b>Check the subscription.</b> It needs Real Time Response, and a response policy that allows custom scripts.",
		"<b>Install the Foundry command line</b> and sign in with <font face='Courier'>foundry login</font>.",
		"<b>Send the app to your Falcon account.</b> In the folder foundry/app:")
	s += [code("foundry apps validate --no-prompt\nfoundry apps deploy --no-prompt --change-type Major --change-log \"First version\"\nfoundry apps list-deployments\nfoundry apps release --change-type Major --deployment-id <id> \\\n    --notes \"First version\" --no-prompt")]
	s += [Paragraph(line, STEP, bulletText="%d." % number) for number, line in enumerate((
		"<b>Install it</b> from the App catalog in Falcon.",
		"<b>Try it on one test computer.</b> Start the checks, wait ten minutes, then read the result."), 5)]
	s += [para("The app has a README with every detail and a checklist. One thing to remember: CrowdStrike can only reach computers where its own program works. A computer without it never shows up there, so keep an eye on the overview too: " + at("Every Windows computer, every day") + "."),
		Paragraph("Looking after it", H1),
		para("Once it runs, it needs little. This is enough:"),
		table((0.2, 0.8), ("When", "What"),
			("Every week", "Open the dashboard. Is there anything new in red? Is there anything that couldn't be checked? Pass the fix list on to whoever does the fixing."),
			("Every month", "Are new computers missing from the list? Is the list of known problems being updated? A check older than a month says little."),
			("When it changes", "A new version of the tool? Unzip it beside the old one. Copy over <b>settings.ini</b>, <b>gates.json</b>, <b>devices.ini</b> and the folders <b>history</b> and <b>systems</b>, whichever you have. Try it, then switch."),
			("When somebody leaves", "Take away their rights on the shared folders. Change the passwords and keys they knew. Is an Azure secret about to run out?"))]

	s += [PageBreak(), Paragraph("Change the gates", H1), para("The gates are yours to change. Click <b>Edit gates</b>. Pick a gate on the left, and decide on the right whether it's red or a warning, or whether it's on at all. Nothing changes until you press <b>Save changes</b>."),
		picture("edit-gates.png", "Rest the mouse on a field for an example.", WIDTH * 0.64),
		para("<b>Add a gate</b> lets you check something of your own:"),
		table((0.36, 0.64), ("Kind of gate", "For example"),
			("Agent or service", "The backup program has to be running"),
			("Program or package", "A program has to be there, or must not be there"),
			("File or folder", "A certain file has to exist"),
			("Local network port", "An old way in has to be closed"),
			("Windows registry value", "A Windows setting has to be on"),
			("Network devices and Azure", "A port on a switch has to be up"),
			("Question to the person", "Has somebody written down who owns this? Yes or no")),
		para("You can write your own reasons and steps for each gate, so people read your words. The changes are kept in a file named <b>gates.json</b>. Copy it to the other computers and they follow the same rules. If you'd rather start over, press <b>Back to the standard gates</b>.")]

	s += [PageBreak(), Paragraph("Good questions", H1),
		Paragraph("Does it send anything about us to the internet?", H2),
		para("No. It downloads a public list of known problems and compares on your own computer. If you say a server faces the internet and give its public name, the tool can visit that name to see whether Cloudflare answers. It asks you first."),
		Paragraph("Why doesn't it need installing?", H2),
		para("Everything it needs is in its own folder. To get rid of it, delete the folder. Its error notes, and anything it couldn't save in its own folder, are in %APPDATA%\\SystemReadiness on Windows and ~/.config/SystemReadiness on Linux."),
		Paragraph("What if a computer has no internet?", H2)]
	s += steps("On a computer that does, open the tool and press <b>Update CVE list</b>.",
		"Copy the file <b>cve.db</b> from the tool's <b>data</b> folder to a USB stick.",
		"On the other computer, press <b>Load CVE list</b> and pick that file. Do this again every week, because an old list counts as red.")
	s += [Paragraph("Something doesn't work", H2),
		table((0.38, 0.62), ("What you see", "What to do"),
			("Windows says it protected your PC", "The file came from the internet, so Windows is careful. First make sure you got it from the release page or your own team. Then right-click the zip, choose Properties, tick Unblock, and unzip it again."),
			("The updates gate can't be checked", "Open Settings, Windows Update, and press Check for updates. When that's done, run the checks again."),
			("The list of known problems can't be downloaded", "Something between you and the internet is stopping it. Use the three steps above."),
			("Another computer doesn't let you in", "Check the name and the account. Then see \"Where a sign-in is needed\". For Windows, use the name of the computer, not its number."),
			("No reports arrive from Group Policy", "The end of gpo/README.md says where to look. Most often it's the rights on the two folders."),
			("Something else", "The tool writes down what went wrong in <b>errors.log</b>. Windows: %APPDATA%\\SystemReadiness\\logs. Linux: ~/.config/SystemReadiness/logs. Send that file to whoever helps you.")),
		Paragraph("For people who write scripts", H2),
		para("README.md has the options, the fields of the reports, and the exit codes: 0 is passed, 1 is blocked, 2 means it couldn't run."),
		Paragraph("A few words explained", H2),
		table((0.24, 0.76), ("Word", "What it means here"),
			("Agent", "A small program that runs quietly in the background and looks after one thing"),
			("Server, workstation", "A server works for many people. A workstation is one person's computer"),
			("Shared folder, share", "A folder on a server that several people or computers can open"),
			("API key", "A long password for programs"),
			("SSH, PowerShell remoting", "The protected ways into a Linux and a Windows computer from somewhere else"),
			("Log", "The diary that a computer or device keeps"))]
	return s


def main():
	# twice: only the first round knows the page numbers
	for _ in range(2):
		doc = Guide(str(OUT), pagesize=letter, leftMargin=54, rightMargin=54, topMargin=54, bottomMargin=54, title="System Readiness: user guide", author="", subject="How to use the tool, what it checks and how it works", invariant=1)
		frame = Frame(54, 54, WIDTH, letter[1] - 108, 0, 0, 0, 0)
		doc.addPageTemplates([PageTemplate("cover", [frame], onPage=cover), PageTemplate("page", [frame], onPage=footer)])
		doc.build(story())
	print(OUT.name)
	return 0


if __name__ == "__main__":
	import crash_log
	sys.exit(crash_log.run("SystemReadiness", main))
