#!/usr/bin/env python3
# window: the main screen. The settings screen is in gate_editor.py and opens inside the same window.
import queue
import subprocess
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import certificate
import crash_log
import cve_feed
import gate_editor
import gates
import history
import outputs
import past_checks
import remote
import system_access
from widgets import CARD, INK, LINE, NAVY, PAGE, Card, Scroller, Tip, YesNo, follow, styles

TITLE = "System Readiness"


class Window:
	def __init__(self, root, args, system):
		self.root, self.args, self.system = root, args, system
		self.jobs = queue.Queue()
		self.busy = False
		self.result = None
		self.settings, self.path, self.problem = None, None, None
		self.answers = {}
		self.family = styles(root)
		self.info = system_access.facts(system)
		root.title(TITLE + (" (SIMULATION)" if system.simulated else ""))
		root.configure(background=PAGE)
		root.minsize(760, 560)
		root.geometry("980x%d" % min(820, root.winfo_screenheight() - 90))
		root.protocol("WM_DELETE_WINDOW", self.close)
		for name in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
			root.bind_all(name, self.wheel)
		self.main = None
		self.editor = None
		self.rebuild()
		self.poll()
		if args.remote:
			self.connect(args.remote, args.user)

	def rebuild(self):
		"""Draw the main screen, again when another system is chosen: its name, questions and buttons can all differ."""
		if self.main:
			self.main.destroy()
		self.main = ttk.Frame(self.root)
		self.main.pack(fill="both", expand=True)
		self.build()
		self.readSettings()

	# ------------------------------------------------------------ layout
	def build(self):
		head = tk.Frame(self.main, background=NAVY)
		head.pack(fill="x")
		names = tk.Frame(head, background=NAVY)
		names.pack(side="left", padx=20, pady=14)
		tk.Label(names, text=self.info["hostname"], background=NAVY, foreground="#FFFFFF", font=(self.family, 17, "bold")).pack(anchor="w")
		tk.Label(names, text=self.info["os"], background=NAVY, foreground="#D6E0EC").pack(anchor="w")
		if self.system.via:
			tk.Label(names, text="Over " + self.system.via, background=NAVY, foreground="#FDE68A").pack(anchor="w")
		self.verdict = tk.Label(head, text="Not checked yet", background="#2B4F80", foreground="#FFFFFF", font=(self.family, 13, "bold"), padx=18, pady=10)
		self.verdict.pack(side="right", padx=20)
		self.otherButton = ttk.Button(head, text="Back to this computer" if self.system.via else "Another system", style="Light.TButton", command=self.goBack if self.system.via else self.askSystem)
		if not self.system.simulated:
			self.otherButton.pack(side="right")
		Tip(self.otherButton, "Checks this computer again." if self.system.via else "Checks another system by host name or IP address: Linux over SSH, Windows over PowerShell remoting. Nothing gets copied to it.")
		if self.system.simulated:
			tk.Label(self.main, text="Simulation: this is a made-up system, not this computer.", background="#FDE68A", foreground=INK, pady=4).pack(fill="x")
		bar = ttk.Frame(self.main, padding=(20, 12, 20, 4))
		bar.pack(fill="x")
		self.runButton = ttk.Button(bar, text="Run checks", style="Main.TButton", command=self.runChecks)
		self.runButton.pack(side="left")
		self.saveButton = ttk.Button(bar, text="Save certificate", command=self.saveCertificate, state="disabled")
		self.saveButton.pack(side="left", padx=8)
		self.pastButton = ttk.Button(bar, text="Past checks", command=self.openPast)
		self.pastButton.pack(side="left")
		Tip(self.runButton, "Checks this system against every gate below. It only looks. Nothing gets installed or changed.")
		self.saveTip = Tip(self.saveButton, "")
		Tip(self.pastButton, "Every run is saved on this computer. Go back to any machine's checks and certificate here.")
		self.editButton = ttk.Button(bar, text="Edit gates", command=self.openEditor)
		self.editButton.pack(side="right")
		Tip(self.editButton, "Add or remove gates, turn them off, and pick which ones block the certificate and which ones only warn.")
		guide = ttk.Button(bar, text="Guide", command=self.openGuide)
		guide.pack(side="right", padx=(0, 8))
		Tip(guide, "Opens the PDF guide: how to use this tool, what it checks and how it works.")
		self.feedButtons = []
		if self.system.windows:
			for text, command, tip in (
				("Load CVE list", self.importFeed, "No internet on this computer? Copy the CVE list from another one and load the file here."),
				("Update CVE list", self.updateFeed, "Downloads the newest CVEs from nvd.nist.gov and www.cisa.gov. Run checks does this by itself when the list is over a day old."),
			):
				button = ttk.Button(bar, text=text, command=command)
				button.pack(side="right", padx=(0, 8))
				Tip(button, tip)
				self.feedButtons.append(button)
		state = ttk.Frame(self.main, padding=(20, 0))
		state.pack(fill="x")
		self.status = ttk.Label(state, text="", style="Page.TLabel")
		follow(self.status).pack(fill="x")
		self.progress = ttk.Progressbar(state, mode="indeterminate")
		self.scroll = Scroller(self.main)
		self.scroll.pack(fill="both", expand=True, padx=(20, 6), pady=(8, 10))
		self.asked = ttk.Frame(self.scroll.inside)
		self.asked.pack(fill="x", padx=(0, 12))
		self.cards = ttk.Frame(self.scroll.inside)
		self.cards.pack(fill="x", padx=(0, 12))

	def wheel(self, event):
		target = self.editor.scroll if self.editor else self.scroll
		target.wheel(event)

	def readSettings(self):
		try:
			self.settings, self.path = gates.load(self.args.config)
			self.problem = None
		except gates.SettingsError as error:
			crash_log.record("The settings couldn't be loaded", error)
			self.settings, self.path, self.problem = None, None, str(error)
		self.answers = self.known()
		self.forget()
		self.drawQuestions()

	def known(self):
		"""Answers that settings.ini gives for this system."""
		found = {}
		asked = {(gate["id"], q["key"]): q for gate in (self.settings or {"gates": []})["gates"] for q in gates.questions(gate)}
		for text in outputs.answersFor(self.args.ini, self.info["hostname"]):
			place, _, value = text.partition("=")
			ident, _, key = place.partition(".")
			if (ident, key) in asked:
				found.setdefault(ident, {})[key] = value == "yes" if asked[ident, key]["kind"] == "check" else value
		return found

	def askSystem(self):
		"""A small form for the name and the account."""
		if self.busy:
			return
		box = tk.Toplevel(self.root, background=PAGE)
		box.title("Check another system")
		box.transient(self.root)
		box.resizable(False, False)
		frame = ttk.Frame(box, padding=20)
		frame.pack()
		fields = []
		for text, tip in (("Host name or IP address", "Such as web01, web01.example.com or 192.0.2.10. For SSH on another port: web01:2222."), ("User name there (optional)", "Leave it empty to use your own sign-in. The password is asked by Windows or ssh itself. This tool never sees it.")):
			label = ttk.Label(frame, text=text, style="Page.TLabel")
			label.pack(anchor="w")
			entry = ttk.Entry(frame, width=44)
			entry.pack(fill="x", pady=(2, 12))
			Tip(label, tip)
			Tip(entry, tip)
			fields.append(entry)
		follow(ttk.Label(frame, text="Linux systems are reached over SSH, Windows systems over PowerShell remoting. Use an account that's an admin there to see everything.", style="Page.TLabel", wraplength=340)).pack(fill="x", pady=(0, 14))

		def go(event=None):
			host, user = (field.get().strip() for field in fields)
			if host:
				box.destroy()
				self.connect(host, user)

		ttk.Button(frame, text="Connect", style="Main.TButton", command=go).pack(side="right")
		ttk.Button(frame, text="Cancel", command=box.destroy).pack(side="right", padx=8)
		box.bind("<Return>", go)
		box.bind("<Escape>", lambda event: box.destroy())
		box.geometry("+%d+%d" % (self.root.winfo_rootx() + 160, self.root.winfo_rooty() + 110))
		fields[0].focus_set()
		self.form = box, fields, go

	def connect(self, host, user):
		def job(say):
			system = remote.open(host, user, window=True)
			return system, system_access.facts(system)
		self.work("Connecting to %s. If it needs a password, a sign-in window opens." % host, job, lambda found: self.use(*found))

	def goBack(self):
		if not self.busy:
			system = system_access.RealSystem()
			self.use(system, system_access.facts(system))

	def use(self, system, info):
		self.system.close()
		self.system, self.info = system, info
		self.rebuild()

	def feedText(self):
		if not self.system.windows:
			return "Known CVEs are read from this system's own package manager."
		try:
			info = cve_feed.info(self.system.cveList() or gates.feedPath())
		except cve_feed.FeedError as error:
			return "%s It is downloaded when the checks run, unless that is turned off in Edit gates." % error
		return "CVE list: %s entries, %s old." % (format(info["count"], ","), gates.plural(max(0, (self.system.now() - info["date"]).days), "day"))

	def forget(self):
		"""Drop the last result: after a changed answer or gate it no longer says anything about this system."""
		self.result = None
		self.verdict.configure(text="Not checked yet", background="#2B4F80")
		self.drawCards()
		self.refresh()

	def refresh(self):
		ready = not self.busy and self.settings is not None
		self.runButton.configure(state="normal" if ready else "disabled")
		passed, failed = bool(self.result and self.result["passed"]), bool(self.result and not self.result["passed"])
		self.saveButton.configure(text="Save fix list" if failed else "Save certificate", state="normal" if ready and self.result else "disabled", style="Main.TButton" if passed else "TButton")
		self.saveTip.text = (
			"Saves a PDF with everything that's blocked, why it matters and how to fix it." if failed else
			"Saves the passing certificate as a PDF." if passed else "Comes alive after a run: the certificate if this system passes, a fix list if it doesn't.")
		self.pastButton.configure(state="disabled" if self.busy else "normal")
		self.otherButton.configure(state="disabled" if self.busy else "normal")
		self.editButton.configure(state="disabled" if self.busy else "normal")
		for button in self.feedButtons:
			button.configure(state="disabled" if self.busy or self.system.simulated else "normal")
		if not self.busy:
			self.progress.stop()
			self.progress.pack_forget()
			self.status.configure(text=self.problem or self.feedText())

	def drawCards(self):
		for child in self.cards.winfo_children():
			child.destroy()
		if self.settings is None:
			return
		ttk.Label(self.cards, text="Gates", style="Head.TLabel").pack(anchor="w", pady=(6, 6))
		results = {item["id"]: item for item in self.result["gates"]} if self.result else {}
		active = [gate for gate in self.settings["gates"] if gate["enabled"]]
		for gate in active:
			Card(self.cards, gate["name"], gate["severity"], gate["why"] or gates.WHY.get(gate["type"], ""), results.get(gate["id"]))
		if not active:
			ttk.Label(self.cards, text="No gates are turned on, so nothing can pass. Use Edit gates to add one.", style="Page.TLabel").pack(anchor="w")

	def drawQuestions(self):
		for child in self.asked.winfo_children():
			child.destroy()
		if self.settings is None:
			return
		asking = [(gate, q) for gate in self.settings["gates"] if gate["enabled"] and gates.applies(gate, self.system) for q in gates.questions(gate)]
		if not asking:
			return
		ttk.Label(self.asked, text="Questions", style="Head.TLabel").pack(anchor="w", pady=(0, 6))
		box = tk.Frame(self.asked, background=CARD, highlightthickness=1, highlightbackground=LINE)
		box.pack(fill="x", pady=(0, 8))
		inside = ttk.Frame(box, style="Card.TFrame", padding=(14, 8))
		inside.pack(fill="x")
		self.rows = []
		for gate, q in asking:
			row = ttk.Frame(inside, style="Card.TFrame")
			given = self.answers.setdefault(gate["id"], {})
			if q["kind"] == "check":
				variable = tk.BooleanVar(self.root, bool(given.get(q["key"], False)))
				tk.Checkbutton(row, text=q["text"], variable=variable, background=CARD, activebackground=CARD, foreground=INK, selectcolor="#FFFFFF", highlightthickness=0, anchor="w").pack(side="left")
				Tip(row.winfo_children()[0], q["hint"])
			else:
				variable = tk.StringVar(self.root, given.get(q["key"], ""))
				label = ttk.Label(row, text=q["text"], style="Card.TLabel", width=34)
				label.pack(side="left")
				Tip(label, q["hint"])
				if q["kind"] == "yesno":
					YesNo(row, variable).pack(side="left")
				else:
					ttk.Entry(row, textvariable=variable, width=40).pack(side="left")
			variable.trace_add("write", lambda *_, given=given, key=q["key"], variable=variable: self.answered(given, key, variable.get()))
			self.rows.append((row, given, q["when"]))
		self.showRows()

	def showRows(self):
		for row, *_ in self.rows:
			row.pack_forget()
		for row, given, when in self.rows:
			if all(given.get(key) == value for key, value in when.items()):
				row.pack(fill="x", pady=4)

	def answered(self, given, key, value):
		given[key] = value
		self.showRows()
		if self.result:
			self.forget()

	# ------------------------------------------------------------ background work
	def work(self, text, job, done):
		"""Run job(say) away from the window, then done(answer) or show what went wrong."""
		if self.busy:
			return
		self.busy = True
		self.refresh()
		self.status.configure(text=text)
		self.progress.pack(fill="x", pady=(6, 0))
		self.progress.start(12)

		def body():
			try:
				answer = job(lambda line: self.jobs.put(("say", line, None)))
				self.jobs.put(("done", answer, done))
			except Exception as error:
				crash_log.record("%s failed" % text, error)
				self.jobs.put(("failed", error, None))

		threading.Thread(target=body, daemon=True).start()

	def poll(self):
		try:
			while True:
				kind, value, done = self.jobs.get_nowait()
				if kind == "say":
					self.status.configure(text=value)
					continue
				self.busy = False
				self.refresh()
				if kind == "done":
					done(value)
				elif isinstance(value, (cve_feed.FeedError, remote.ConnectError)):
					messagebox.showerror(TITLE, str(value), parent=self.root)
				elif isinstance(value, system_access.ConnectionLost):
					messagebox.showerror(TITLE, "%s\n\nThis check stopped before the end, so there's no result. Run it again: the tool connects again by itself." % value, parent=self.root)
				elif isinstance(value, OSError):
					messagebox.showerror(TITLE, "That didn't work: %s\n\nCheck the network connection and any proxy." % value, parent=self.root)
				else:
					messagebox.showerror(TITLE, crash_log.explain(value), parent=self.root)
		except queue.Empty:
			pass
		finally:
			self.timer = self.root.after(120, self.poll)

	def runChecks(self):
		settings, answers = self.settings, {ident: dict(given) for ident, given in self.answers.items()}
		self.forget()
		self.work(
			"Starting the checks", lambda say: (answers, gates.run(settings, self.system, answers, lambda number, total, gate: say("Checking %d of %d: %s" % (number, total, gate["name"])), say)),
			self.finished)

	def finished(self, value):
		answers, result = value
		if answers != self.answers:
			self.status.configure(text="An answer changed during the checks. Run them again.")
			return
		self.result = result
		try:
			paths, trouble = outputs.deliver(self.args.ini, result)
			saved = trouble or ("Saved under Past checks: %s" % paths[0].name if len(paths) == 1 and paths[0].parent in history.folders() else "Saved: %s" % ", ".join(str(path) for path in paths))
		except OSError as error:
			crash_log.record("The run couldn't be saved to the history", error)
			saved = "This run couldn't be saved under Past checks: the folder is read-only."
		count = len(gates.warnings(result))
		if result["passed"]:
			self.verdict.configure(text="Passed" + (", " + gates.plural(count, "warning") if count else ""), background="#15803D")
		else:
			blocked = sum(gate["status"] == gates.RED for gate in result["gates"])
			self.verdict.configure(text="%s blocked" % gates.plural(blocked, "gate") if blocked else "Nothing was checked", background="#B91C1C")
		self.drawCards()
		self.refresh()
		self.status.configure(text=saved)

	def saveCertificate(self):
		path = past_checks.savePdf(self.root, self.result, certificate.build(self.result) if self.result["passed"] else certificate.fixList(self.result))
		if path:
			self.status.configure(text="Saved: %s" % path)

	def openGuide(self):
		guide = gates.HOME / "User Guide.pdf"
		if not guide.is_file():
			messagebox.showinfo(TITLE, "The guide isn't in the tool's folder: %s" % guide, parent=self.root)
			return
		try:
			if system_access.os.name == "nt":
				system_access.os.startfile(guide)
			else:
				subprocess.Popen(["xdg-open", str(guide)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
		except OSError as error:
			crash_log.record("The guide couldn't be opened", error)
			messagebox.showinfo(TITLE, "The guide couldn't be opened from here. You'll find it at %s" % guide, parent=self.root)

	def updateFeed(self):
		if not messagebox.askokcancel(TITLE, "This downloads the CVE list from nvd.nist.gov and www.cisa.gov.\n\nThe first time takes a few minutes and about 300 MB. After that it's a small update, as long as the list is less than a week old.\n\nNothing about this computer is sent.", parent=self.root):
			return
		self.work("Updating the CVE list", lambda say: cve_feed.update(gates.feedTarget(), say), self.feedReady)

	def importFeed(self):
		path = filedialog.askopenfilename(parent=self.root, title="Load CVE list", filetypes=[("CVE list", "*.db *.gz"), ("All files", "*")])
		if path:
			self.work("Loading the CVE list", lambda say: cve_feed.importList(path, gates.feedTarget()), self.feedReady)

	def feedReady(self, info):
		self.forget()

	# ------------------------------------------------------------ settings screen
	def openEditor(self):
		if self.busy:
			return
		settings = self.settings
		if settings is None:
			if not messagebox.askyesno(TITLE, "%s\n\nStart again from the standard gates? The broken file is only replaced when you save." % self.problem, parent=self.root):
				return
			settings = gates.defaults()
		path = self.path or (Path(self.args.config) if self.args.config else gates.settingsPath())
		self.main.pack_forget()
		self.editor = gate_editor.Editor(self.root, settings, path, self.closeEditor)
		self.editor.frame.pack(fill="both", expand=True)

	def openPast(self):
		if self.busy:
			return
		self.main.pack_forget()
		self.editor = past_checks.PastChecks(self.root, self.closeEditor)
		self.editor.frame.pack(fill="both", expand=True)

	def closeEditor(self, saved):
		self.editor.frame.destroy()
		self.editor = None
		self.main.pack(fill="both", expand=True)
		if saved:
			self.readSettings()

	def close(self):
		if self.editor and not self.editor.mayLeave():
			return
		self.root.after_cancel(self.timer)
		self.system.close()
		self.root.destroy()


def start(args, system):
	if system_access.os.name == "nt":
		import ctypes
		try:
			ctypes.windll.shcore.SetProcessDpiAwareness(1)
		except (AttributeError, OSError) as error:
			crash_log.record("Sharp text on high-resolution screens isn't available", error)
	root = tk.Tk()
	crash_log.watch(root, lambda text: messagebox.showerror(TITLE, text, parent=root))
	Window(root, args, system)
	root.mainloop()
	return 0
