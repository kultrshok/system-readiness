#!/usr/bin/env python3
# gate_editor: the settings screen. Works on a copy, so nothing changes until Save.
import copy
import tkinter as tk
from tkinter import messagebox, ttk

import crash_log
import gates
import network_gates
import platforms
from widgets import CARD, INK, LINE, NAVY, Scroller, Tip, face, follow

SEVERITY = {gates.RED: "Red: blocks the certificate", gates.WARNING: "Warning: printed on the certificate"}
FINE = {gates.RED: "Red", gates.WARNING: "Warning", gates.NOTE: "Note only"}
PLATFORM = {"both": "Windows and Linux", "windows": "Windows only", "linux": "Linux only"}
ANYWHERE = dict(PLATFORM, network="Network devices")
ROLE = {"both": "Workstations and servers", "workstation": "Workstations only", "server": "Servers only"}
TITLE = "Edit gates"
HINTS = {
	"name": "What people see on the screen and on the certificate.",
	"enabled": "Turned off, the gate isn't checked. The certificate says which gates were off.",
	"severity": "Red stops the certificate. Warning lets the system pass and gets printed on the certificate.",
	"platform": "Pick one system to skip this gate on the other.",
	"role": "Windows says which one it is. On Linux the tool goes by the edition, the kind of computer and whether it starts with a desktop. In doubt it's a server.",
	"why": "One or two sentences. People fix things faster when they know why.",
	"help": "Your own steps go first when this gate fails. Portal links, team names, ticket queues: put them here.",
	"windowsServices": "The short service name, as sc query shows it. Not the display name.",
	"linuxServices": "The systemd unit name, without .service.",
	"windowsPaths": "Full paths. %ProgramFiles% and * work.",
	"linuxPaths": "Full paths. * works.",
	"stoppedSeverity": "Installed but stopped is not the same as missing. Decide how hard to be on it.",
	"healthSeverity": "In reduced functionality mode the sensor runs but protects next to nothing.",
	"otherSeverity": "Feature and bug fix updates. Security updates always count as a failure.",
	"restartSeverity": "Until the restart, the old code is still running.",
	"supportSeverity": "Out of support means no more security fixes, ever.",
	"extendedSupport": "Tick this only if this fleet really has the contract and the systems are enrolled.",
	"autoUpdate": "Fetches the newest CVEs before each run when the list is over a day old. Turn it off for machines without internet.",
	"maxAgeDays": "Older than this counts as a failure: a stale list can't prove anything.",
	"minScore": "CVSS runs from 0 to 10. 7 and up is high, 9 and up is critical.",
	"unmatchedSeverity": "Programs the CVE list doesn't know by name. Not checked isn't the same as safe.",
	"openSeverity": "Records from the last 3 years that name no fixed version, or that the vendor disputes.",
	"accepted": "Example: CVE-2026-12345 vendor fix due in March. These still show as a warning on the certificate.",
	"unverifiedSeverity": "What to do when somebody says Cloudflare is set up and the tool can't prove it.",
	"programName": "Windows: the start of the name in Installed apps. Linux: the exact package name.",
	"minVersion": "Example: 7.4.2. Leave it empty to accept any version.",
	"mustBe": "Use the second choice for things that shouldn't be here.",
	"minVersions": "Example: cisco-ios 17.9.5. More release trains in use? Give each one its own line. The makes: " + ", ".join(platforms.KINDS),
	"skipOn": "These makes aren't checked by this gate, and the report says so. The makes: " + ", ".join(platforms.KINDS),
	"onlyOn": "The makes: " + ", ".join(platforms.KINDS),
	"servers": "Names or addresses, the way the device has them in its settings.",
	"communitySeverity": "SNMP v2c is still common for monitoring. Names like public always count as a failure.",
	"probe": "One connection to port 23, closed right away. It finds what the settings don't say.",
	"maxCpu": "The average the device gives, over five minutes where it has that.",
	"maxMemory": "Some makes sit at 70 percent all day. That's fine.",
	"loadSeverity": "Busy isn't broken, so this is a warning unless you say otherwise.",
	"needed": "Tick this when a device without a failover partner isn't acceptable.",
	"command": "Example: show ip ssh. Only commands that look are allowed: no | and no >.",
	"mustContain": "Upper and lower case don't matter.",
	"mustNotContain": "Upper and lower case don't matter.",
	"oid": "Example: 1.3.6.1.2.1.1.5.0 is the device's name.",
	"azureOnlySeverity": "Azure doesn't know what runs inside the appliance: its version, logs and ways in.",
	"ports": "Open to the whole internet, these fail the gate. For the gate about ports that have to be up: port names such as Gi1/0/1.",
	"ignoreNics": "For the card that visitors come in through, where 443 is meant to be open.",
	"routeSeverity": "Set this to a note when Azure Route Server or another subscription sends the traffic.",
	"port": "Only checks this computer, from this computer.",
	"key": r"Example: SYSTEM\CurrentControlSet\Control\Lsa",
	"valueName": "The name of the value inside that key.",
	"expected": "What passes. Anything else fails.",
	"question": "Ask it so that yes or no is a full answer.",
}


class Editor:
	def __init__(self, root, settings, path, onClose):
		self.root, self.path, self.onClose = root, path, onClose
		self.settings = copy.deepcopy(settings)
		self.before = copy.deepcopy(settings)
		self.index = None
		self.readers = {}
		self.frame = ttk.Frame(root)
		head = tk.Frame(self.frame, background=NAVY)
		head.pack(fill="x")
		tk.Label(head, text=TITLE, background=NAVY, foreground="#FFFFFF", font=face(15, "bold")).pack(side="left", padx=20, pady=14)
		ttk.Button(head, text="Close", command=self.leave).pack(side="right", padx=(8, 20))
		ttk.Button(head, text="Save", style="Light.TButton", command=self.save).pack(side="right")
		ttk.Label(self.frame, text="Changes are saved to %s" % path, style="Page.TLabel", padding=(20, 8)).pack(anchor="w")
		body = ttk.Frame(self.frame, padding=(20, 0, 6, 12))
		body.pack(fill="both", expand=True)
		left = ttk.Frame(body)
		left.pack(side="left", fill="y", padx=(0, 14))
		self.list = tk.Listbox(left, width=30, activestyle="none", exportselection=False, background=CARD, foreground=INK, selectbackground="#BFD3EC", selectforeground=INK, highlightthickness=1, highlightbackground=LINE, borderwidth=0)
		self.list.pack(fill="both", expand=True)
		self.list.bind("<<ListboxSelect>>", lambda event: self.pick())
		order = ttk.Frame(left)
		order.pack(fill="x", pady=(8, 0))
		ttk.Button(order, text="Up", width=5, command=lambda: self.move(-1)).pack(side="left")
		ttk.Button(order, text="Down", width=6, command=lambda: self.move(1)).pack(side="left", padx=6)
		ttk.Button(order, text="Remove", width=8, command=self.remove).pack(side="left")
		self.menu = tk.Menu(root, tearoff=False)
		network = tk.Menu(self.menu, tearoff=False)
		for kind, spec in gates.TYPES.items():
			(network if kind in network_gates.TYPES else self.menu).add_command(label=spec["label"], command=lambda kind=kind: self.add(kind))
		self.menu.add_cascade(label="Network devices and Azure", menu=network)
		self.addButton = ttk.Button(left, text="Add a gate", command=self.showMenu)
		self.addButton.pack(fill="x", pady=(8, 0))
		Tip(self.addButton, "Agents, programs, files, ports, registry values, network devices or a question to the person. Pick one and fill in the fields.")
		ttk.Button(left, text="Back to the standard gates", command=self.standard).pack(fill="x", pady=(8, 0))
		if not any(gate["type"] in network_gates.TYPES for gate in self.settings["gates"]):
			ttk.Button(left, text="Add the network gates", command=self.addNetwork).pack(fill="x", pady=(8, 0))
		self.scroll = Scroller(body)
		self.scroll.pack(side="left", fill="both", expand=True)
		self.form = None
		self.escape = root.bind("<Escape>", lambda event: self.leave())
		self.frame.bind("<Destroy>", lambda event: self.gone(event))
		self.fill()
		self.select(0)

	def gone(self, event):
		if event.widget is self.frame:
			self.root.unbind("<Escape>")
			self.menu.destroy()

	def showMenu(self):
		try:
			self.menu.tk_popup(self.addButton.winfo_rootx(), self.addButton.winfo_rooty() + self.addButton.winfo_height())
		finally:
			self.menu.grab_release()

	# ------------------------------------------------------------ the list
	def fill(self):
		self.list.delete(0, "end")
		for gate in self.settings["gates"]:
			state = "off" if not gate["enabled"] else gate["severity"]
			self.list.insert("end", " %s  (%s)" % (gate["name"], state))

	def select(self, index):
		"""Show another gate. The fields of the one before are read first by the caller."""
		self.index = index if 0 <= index < len(self.settings["gates"]) else None
		self.list.selection_clear(0, "end")
		if self.index is not None:
			self.list.selection_set(self.index)
			self.list.see(self.index)
		self.draw()

	def pick(self):
		chosen = self.list.curselection()
		if not chosen or chosen[0] == self.index:
			return
		if self.keep():
			self.select(chosen[0])
		else:
			self.list.selection_clear(0, "end")
			self.list.selection_set(self.index)

	def move(self, step):
		rows = self.settings["gates"]
		if self.index is None or not self.keep() or not 0 <= self.index + step < len(rows):
			return
		rows[self.index], rows[self.index + step] = rows[self.index + step], rows[self.index]
		self.fill()
		self.select(self.index + step)

	def remove(self):
		if self.index is None:
			return
		del self.settings["gates"][self.index]
		self.fill()
		self.select(min(self.index, len(self.settings["gates"]) - 1))

	def add(self, kind):
		if not self.keep():
			return
		if len(self.settings["gates"]) >= gates.MAX_GATES:
			messagebox.showinfo(TITLE, "There can be at most %d gates." % gates.MAX_GATES, parent=self.root)
			return
		spec = gates.TYPES[kind]
		name = "New gate: " + spec["label"]
		self.settings["gates"].append({
			"id": gates.newIdent(name, self.settings["gates"]), "name": name, "type": kind, "enabled": True, "severity": gates.RED,
			"platform": "windows" if kind == "registry" else "both", "role": "both", "why": "", "help": [], "options": {o["key"]: copy.copy(o["default"]) for o in spec["options"]},
		})
		self.fill()
		self.select(len(self.settings["gates"]) - 1)

	def standard(self):
		if messagebox.askyesno(TITLE, "Replace this list with the standard gates? Nothing is saved until you press Save.", parent=self.root):
			self.settings = gates.defaults()
			self.fill()
			self.select(0)

	def addNetwork(self):
		"""For settings from before the tool knew network devices."""
		if self.keep():
			self.settings["gates"] += gates.networkGates(self.settings)
			self.fill()
			self.select(len(self.settings["gates"]) - 1)

	# ------------------------------------------------------------ the form
	def draw(self):
		if self.form:
			self.form.destroy()
		self.readers = {}
		self.form = tk.Frame(self.scroll.inside, background=CARD, highlightthickness=1, highlightbackground=LINE)
		self.form.pack(fill="x", padx=(0, 12))
		self.scroll.canvas.yview_moveto(0)
		inside = ttk.Frame(self.form, style="Card.TFrame", padding=(18, 14))
		inside.pack(fill="x")
		if self.index is None:
			ttk.Label(inside, text="No gates yet. Use Add a gate.", style="Card.TLabel").pack(anchor="w")
			return
		gate = self.settings["gates"][self.index]
		spec = gates.TYPES[gate["type"]]
		ttk.Label(inside, text=spec["label"], style="Dim.TLabel").pack(anchor="w", pady=(0, 8))
		self.textField(inside, "name", "Name", gate["name"])
		self.checkField(inside, "enabled", "This gate is on", gate["enabled"])
		self.choiceField(inside, "severity", "When it fails", gate["severity"], SEVERITY)
		# the gates for network devices know by themselves what they're for
		if gate["type"] not in network_gates.TYPES:
			self.choiceField(inside, "platform", "Applies to", gate["platform"], ANYWHERE if gate["type"] == "question" else PLATFORM)
			self.choiceField(inside, "role", "Kind of system", gate["role"], ROLE)
		for o in spec["options"] + [gates.WHYTEXT, gates.HELP]:
			own = o["key"] not in gate["options"]
			key, value = o["key"] if own else "option." + o["key"], gate[o["key"]] if own else gate["options"][o["key"]]
			if o["kind"] == "severity":
				self.choiceField(inside, key, o["label"], value, FINE)
			elif o["kind"] == "choice":
				self.choiceField(inside, key, o["label"], value, {c: c.capitalize() for c in o["choices"]})
			elif o["kind"] == "yesno":
				self.checkField(inside, key, o["label"], value)
			elif o["kind"] == "lines":
				self.linesField(inside, key, o["label"], value)
			else:
				self.textField(inside, key, o["label"], "%g" % value if o["kind"] == "number" else value)
				if o["kind"] == "number":
					read = self.readers[key]
					self.readers[key] = lambda read=read, label=o["label"]: self.number(read(), label)

	def number(self, text, label):
		try:
			value = float(text)
			return int(value) if value.is_integer() else value
		except (ValueError, OverflowError):
			raise gates.SettingsError("%s has to be a number." % label) from None

	def label(self, parent, text, key):
		label = ttk.Label(parent, text=text, style="Card.TLabel")
		follow(label).pack(fill="x", pady=(10, 3))
		self.hint(label, key)

	def hint(self, widget, key):
		text = HINTS.get(key.rpartition(".")[2])
		if text:
			Tip(widget, text)

	def textField(self, parent, key, label, value):
		self.label(parent, label, key)
		entry = ttk.Entry(parent)
		entry.insert(0, value)
		entry.pack(fill="x")
		self.hint(entry, key)
		self.readers[key] = entry.get

	def checkField(self, parent, key, label, value):
		variable = tk.BooleanVar(self.root, value)
		box = tk.Checkbutton(parent, text=label, variable=variable, background=CARD, activebackground=CARD, foreground=INK, selectcolor="#FFFFFF", highlightthickness=0)
		box.pack(anchor="w", pady=(10, 0))
		self.hint(box, key)
		self.readers[key] = variable.get

	def choiceField(self, parent, key, label, value, choices):
		self.label(parent, label, key)
		box = ttk.Combobox(parent, state="readonly", values=list(choices.values()), width=40)
		box.set(choices[value])
		box.pack(anchor="w")
		# the wheel scrolls the page: it must not change a setting on the way past
		for name in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
			box.bind(name, lambda event: (self.scroll.wheel(event), "break")[1])
		self.hint(box, key)
		self.readers[key] = lambda: list(choices)[box.current()]

	def linesField(self, parent, key, label, value):
		self.label(parent, label if "per line" in label else label + ", one per line", key)
		area = tk.Text(parent, height=max(3, min(8, len(value) + 1)), wrap="none", background=CARD, foreground=INK, highlightthickness=1, highlightbackground=LINE, borderwidth=0, undo=True, font="TkFixedFont")
		area.insert("1.0", "\n".join(value))
		area.pack(fill="x")
		self.hint(area, key)
		self.readers[key] = lambda: [line.strip() for line in area.get("1.0", "end").splitlines() if line.strip()]

	def current(self):
		"""The gate as it stands in the fields, checked."""
		gate = copy.deepcopy(self.settings["gates"][self.index])
		for key, read in self.readers.items():
			if key.startswith("option."):
				gate["options"][key[7:]] = read()
			else:
				gate[key] = read()
		return gates.cleanGate(gate)

	def keep(self, quiet=False):
		"""Take the fields over into the working copy. False when something in them isn't right."""
		if self.index is None:
			return True
		try:
			gate = self.current()
		except gates.SettingsError as error:
			if not quiet:
				messagebox.showwarning(TITLE, str(error), parent=self.root)
			return False
		if gate != self.settings["gates"][self.index]:
			self.settings["gates"][self.index] = gate
			self.fill()
			self.list.selection_set(self.index)
		return True

	# ------------------------------------------------------------ leaving
	def save(self):
		if not self.keep():
			return
		try:
			gates.save(self.settings, self.path)
		except gates.SettingsError as error:
			messagebox.showerror(TITLE, str(error), parent=self.root)
			return
		crash_log.write("note", "Gates saved: %d" % len(self.settings["gates"]))
		self.onClose(True)

	def mayLeave(self):
		if self.keep(quiet=True) and self.settings == self.before:
			return True
		return messagebox.askyesno(TITLE, "Close without saving your changes?", parent=self.root)

	def leave(self):
		if self.mayLeave():
			self.onClose(False)
