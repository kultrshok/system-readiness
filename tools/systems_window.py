#!/usr/bin/env python3
# systems_window: the dashboard and the list behind it. Opens inside the main window.
import queue
import threading
import tkinter as tk
import tkinter.font
import webbrowser
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk

import certificate
import crash_log
import dashboard
import gates
import systems
from dashboard import COLORS, STACK
from systems import WORDS
from widgets import CARD, GRAY, INK, LINE, NAVY, TIP_DELAY, Card, Scroller, Tip, face, follow, lineHeight, scale

TITLE = "Dashboard"
ALL = "All"
MAX_CARDS_LISTED = 5000
# the chart colors, darker where they have to be read as text
INKS = {systems.PASSED: "#15803D", systems.WARNINGS: "#92400E", systems.BLOCKED: "#B91C1C", systems.UNREACHED: "#4B5563"}


class Chart(tk.Canvas):
	"""Draws itself again at every width. Marks can have hover help and something to do on a click."""

	def __init__(self, parent, draw, high):
		super().__init__(parent, background=CARD, highlightthickness=0, height=high)
		self.draw, self.areas, self.wide, self.over, self.box, self.timer = draw, [], 0, None, None, None
		self.bind("<Configure>", self.resize)
		# Enter as well: the mouse can already be on a bar when the chart appears
		for name in ("<Enter>", "<Motion>"):
			self.bind(name, lambda event: self.hover(event.x, event.y))
		self.bind("<Leave>", lambda event: self.check())
		self.bind("<Button-1>", self.click)
		self.bind("<Destroy>", lambda event: self.hide())
		# the same with the keyboard: Tab to the chart, up and down along the bars, Enter opens one
		self.marked = 0
		self.bind("<FocusIn>", lambda event: self.mark(0))
		self.bind("<FocusOut>", lambda event: self.delete("mark"))
		self.bind("<Up>", lambda event: self.mark(-1))
		self.bind("<Down>", lambda event: self.mark(1))
		self.bind("<Return>", lambda event: self.areas and self.areas[self.marked][5]())

	def mark(self, step):
		self.delete("mark")
		if not self.areas:
			return
		self.marked = max(0, min(len(self.areas) - 1, self.marked + step))
		left, top, right, bottom = self.areas[self.marked][:4]
		self.create_rectangle(left + 1, top + 1, right - 2, bottom - 2, outline=INK, width=2, tags="mark")

	def resize(self, event):
		if event.width != self.wide and event.width > 1:
			self.wide = event.width
			self.hide()
			self.delete("all")
			self.areas = []
			self.draw(self, event.width)
			self.configure(takefocus=any(area[5] for area in self.areas))

	def target(self, left, top, right, bottom, tip, click=None):
		"""An area around a mark, larger than the mark itself."""
		self.areas.append((left, top, right, bottom, tip, click))

	def at(self, x, y):
		return next((area for area in self.areas if area[0] <= x < area[2] and area[1] <= y < area[3]), None)

	def hover(self, x, y):
		area = self.at(x, y)
		if area is self.over:
			return
		self.hide()
		self.over = area
		self.configure(cursor="hand2" if area and area[5] else "")
		if area:
			self.timer = self.after(TIP_DELAY, self.show)

	def check(self):
		"""Goes by where the mouse really is. Windows says it left when only the help box opened, and closing the box for that makes it flicker."""
		x, y = self.winfo_pointerx() - self.winfo_rootx(), self.winfo_pointery() - self.winfo_rooty()
		if self.over and not (0 <= x < self.winfo_width() and self.at(x, y) is self.over):
			self.hide()
		elif self.box:
			self.timer = self.after(150, self.check)

	def show(self):
		self.timer = None
		if not self.over or not self.winfo_viewable():
			return
		box = tk.Toplevel(self)
		# out of sight until it has its place
		box.withdraw()
		box.wm_overrideredirect(True)
		tk.Label(box, text=self.over[4], background="#111827", foreground="#FFFFFF", justify="left", wraplength=360, padx=10, pady=7).pack()
		box.update_idletasks()
		x, y = self.winfo_pointerxy()
		wide, high = box.winfo_reqwidth(), box.winfo_reqheight()
		# beside the mouse, on the other side near an edge, never under it
		box.wm_geometry("+%d+%d" % (x + 14 if x + 14 + wide < self.winfo_screenwidth() else max(0, x - wide - 10), y + 18 if y + 18 + high < self.winfo_screenheight() else max(0, y - high - 10)))
		box.deiconify()
		self.box = box
		self.timer = self.after(150, self.check)

	def hide(self):
		if self.timer:
			self.after_cancel(self.timer)
		if self.box:
			self.box.destroy()
		self.timer = self.box = self.over = None

	def click(self, event):
		area = self.at(event.x, event.y)
		self.hide()
		if area and area[5]:
			area[5]()


class Systems:
	def __init__(self, root, ini, onClose):
		self.root, self.ini, self.onClose = root, ini, onClose
		self.rows, self.chosen, self.filters = [], [], {}
		self.order, self.backwards = "state", False
		self.group, self.jobs, self.busy, self.timer = None, queue.Queue(), False, None
		self.frame = ttk.Frame(root)
		bar = ttk.Frame(self.frame, padding=(20, 14, 20, 6))
		bar.pack(fill="x")
		self.chartsButton = ttk.Button(bar, text="Charts", command=self.showCharts)
		self.chartsButton.pack(side="left")
		self.listButton = ttk.Button(bar, text="List", command=lambda: self.showList({}))
		self.listButton.pack(side="left", padx=8)
		self.exportButton = ttk.Button(bar, text="Export reports", command=self.export)
		self.exportButton.pack(side="right")
		add = ttk.Button(bar, text="Import reports", command=self.add)
		add.pack(side="right", padx=8)
		Tip(self.chartsButton, "The big picture. Click a bar or a number to see the systems behind it.")
		Tip(self.listButton, "Every system, worst first.")
		Tip(self.exportButton, "Writes the dashboard as a web page to share, two CSV files and a Markdown file for other tools.")
		Tip(add, "Adds the saved checks in a folder to this list, such as an older history folder or the share that Group Policy runs write to.")
		self.status = ttk.Label(self.frame, style="Page.TLabel", padding=(20, 0))
		follow(self.status, 40).pack(fill="x")
		self.charts = Scroller(self.frame)
		self.scroll = self.charts
		self.buildList()
		root.bind("<Escape>", lambda event: self.leave())
		self.frame.bind("<Destroy>", self.gone)
		self.poll()
		self.load()
		self.showCharts()
		self.frame.focus_set()

	def gone(self, event):
		if event.widget is self.frame:
			self.root.unbind("<Escape>")
			self.root.after_cancel(self.timer)

	# ------------------------------------------------------------ background work: a list on a share can take a while
	def work(self, text, job, done):
		if self.busy:
			return
		self.busy = True
		self.status.configure(text=text)

		def body():
			try:
				self.jobs.put((done, job(), None))
			except Exception as error:
				crash_log.record("%s failed" % text, error)
				self.jobs.put((None, None, error))
		threading.Thread(target=body, daemon=True).start()

	def poll(self):
		try:
			done, answer, error = self.jobs.get_nowait()
			self.busy = False
			if error:
				self.say()
				messagebox.showerror(TITLE, str(error) if isinstance(error, (gates.SettingsError, OSError)) else crash_log.explain(error), parent=self.root)
			else:
				done(answer)
		except queue.Empty:
			pass
		finally:
			self.timer = self.root.after(80, self.poll)

	def load(self, note=""):
		def done(rows):
			self.rows = rows
			self.group = self.group or dashboard.startGroup(rows)
			self.exportButton.configure(state="normal" if rows else "disabled")
			if self.scroll is self.charts:
				self.showCharts()
			else:
				self.fill()
			self.say(note)
		self.work("Reading the list of systems", lambda: systems.listAll(self.ini), done)

	def say(self, note=""):
		if not self.ini["keep_systems"]:
			note = note or "The list is turned off: keep_systems = no in settings.ini. New checks aren't added."
		self.status.configure(text=note or (systems.summary(self.rows) if self.rows else "Nothing here yet. Every system you check gets added by itself. Simulations don't."))

	# ------------------------------------------------------------ charts
	def showCharts(self):
		self.listFrame.pack_forget()
		self.chartsButton.configure(style="Main.TButton")
		self.listButton.configure(style="TButton")
		self.scroll = self.charts
		self.charts.pack(fill="both", expand=True, padx=(20, 6), pady=(8, 10))
		for child in self.charts.inside.winfo_children():
			child.destroy()
		self.charts.canvas.yview_moveto(0)
		if not self.rows:
			if self.busy:
				ttk.Label(self.charts.inside, text="Reading the list of systems. One moment.", style="Head.TLabel").pack(pady=60)
			return
		inside = ttk.Frame(self.charts.inside)
		inside.pack(fill="x", padx=(0, 12))
		self.tiles(inside)
		box = self.card(inside, "Where they are", "Click a line to see those systems.")
		pick = tk.Frame(box, background=CARD)
		pick.pack(fill="x", padx=14, pady=(0, 6))
		for group in systems.GROUPS:
			ttk.Radiobutton(pick, text=group, value=group, variable=self.groupVariable(), command=self.regroup, style="Choice.Toolbutton").pack(side="left", padx=(0, 4))
		self.legend(box, [(COLORS[state], WORDS[state]) for state in STACK])
		parts = dashboard.split(self.rows, self.group)
		self.bars(box, [(name, [(COLORS[state], counts[state]) for state in STACK], dashboard.words(counts), lambda names=names, name=name: self.showList({"group": (self.group, names, name)})) for name, names, counts in parts])
		failing = dashboard.openGates(self.rows)
		box = self.card(inside, "What fails most", "Click a gate to see where it fails." if failing else "Nothing. No gate is red or a warning.")
		if failing:
			self.legend(box, [(COLORS[systems.BLOCKED], "Red"), (COLORS[systems.WARNINGS], "Warning")])
			self.bars(box, [(name, [(COLORS[systems.BLOCKED], red), (COLORS[systems.WARNINGS], warned)], "Red: %d, warning: %d" % (red, warned), lambda name=name: self.showList({"gate": name})) for name, red, warned in failing])
		box = self.card(inside, "Over time", "How the systems on this list were doing at the time.")
		self.legend(box, [(COLORS[state], WORDS[state]) for state in STACK])
		self.columns(box, dashboard.trend(self.rows))
		# everything gets its final size before the first look
		self.root.update_idletasks()

	def groupVariable(self):
		if not hasattr(self, "groupChoice"):
			self.groupChoice = tk.StringVar(self.root, self.group)
		return self.groupChoice

	def regroup(self):
		self.group = self.groupChoice.get()
		place = self.charts.canvas.yview()[0]
		self.showCharts()
		self.root.update_idletasks()
		self.charts.canvas.yview_moveto(place)

	def tiles(self, parent):
		row = ttk.Frame(parent)
		row.pack(fill="x", pady=(0, 10))
		good, percent = dashboard.ready(self.rows)
		counts = systems.count(self.rows)
		items = [("%d%%" % percent, "Ready: %d of %d" % (good, len(self.rows)), None, None)] + [(str(counts[state]), WORDS[state], COLORS[state], state) for state in STACK]
		for number, (big, text, color, state) in enumerate(items):
			row.columnconfigure(number, weight=1, uniform="tiles")
			box = tk.Frame(row, background=CARD, highlightthickness=1, highlightbackground=LINE)
			box.grid(row=0, column=number, sticky="nsew", padx=(0 if number == 0 else 8, 0))
			tk.Frame(box, background=color or NAVY, height=5).pack(fill="x")
			labels = [tk.Label(box, text=big, background=CARD, foreground=INK, font=face(20, "bold")), tk.Label(box, text=text, background=CARD, foreground=INK, justify="left", anchor="nw")]
			labels[0].pack(anchor="w", padx=12, pady=(6, 0))
			follow(labels[1]).pack(fill="x", padx=12, pady=(0, 10))
			if state:
				for widget in [box] + labels:
					widget.configure(cursor="hand2")
					widget.bind("<Button-1>", lambda event, state=state: self.showList({"state": state}))
				# the same with Tab and Enter
				box.configure(takefocus=True, highlightcolor=INK)
				box.bind("<Return>", lambda event, state=state: self.showList({"state": state}))
				Tip(labels[1], "Click to see them.")
			else:
				Tip(labels[1], "Systems that passed every red gate, with or without warnings.")

	def card(self, parent, title, text):
		box = tk.Frame(parent, background=CARD, highlightthickness=1, highlightbackground=LINE)
		box.pack(fill="x", pady=(0, 10))
		tk.Label(box, text=title, background=CARD, foreground=NAVY, font=face(12, "bold")).pack(anchor="w", padx=14, pady=(10, 0))
		tk.Label(box, text=text, background=CARD, foreground=GRAY).pack(anchor="w", padx=14, pady=(0, 6))
		return box

	def legend(self, parent, items):
		row = tk.Frame(parent, background=CARD)
		row.pack(fill="x", padx=14, pady=(0, 6))
		for color, text in items:
			tk.Frame(row, background=color, width=11, height=11).pack(side="left", padx=(0, 6))
			tk.Label(row, text=text, background=CARD, foreground=INK).pack(side="left", padx=(0, 14))

	def bars(self, parent, items):
		"""items: [(name, [(color, count)], hover text, click)]"""
		most = max(sum(number for _, number in parts) for _, parts, _, _ in items)
		# rows grow with the text, or names run into each other on a screen that's set to 150 percent
		line = lineHeight(self.root)
		tall = line + 13
		thick = min(24, line + 1)

		def draw(chart, width):
			left = int(width * 0.3)
			room = width - left - 4 * line
			for index, (name, parts, tip, click) in enumerate(items):
				top = index * tall + (tall - thick) // 2
				chart.create_text(left - 12, index * tall + tall // 2, text=self.cut(name, left - 16), anchor="e", fill=INK, font=face(10))
				x, total = left, sum(number for _, number in parts)
				for color, number in parts:
					if number:
						long = max(3, room * number / most)
						chart.create_rectangle(x, top, x + long, top + thick, fill=color, outline="")
						# a gap keeps neighbors apart without a border
						x += long + 2
				chart.create_text(x + 6, index * tall + tall // 2, text=str(total), anchor="w", fill=INK, font=face(10))
				chart.target(0, index * tall, width, (index + 1) * tall, "%s\n%s" % (name, tip), click)
		Chart(parent, draw, len(items) * tall).pack(fill="x", padx=14, pady=(0, 12))

	def cut(self, text, width):
		font = tk.font.Font(self.root, face(10))
		if font.measure(text) <= width:
			return text
		while text and font.measure(text + "...") > width:
			text = text[:-1]
		return text + "..."

	def columns(self, parent, points):
		most = max([sum(counts.values()) for _, counts in points] + [1])
		high, line = 170, lineHeight(self.root, 9)
		above = line // 2 + 4

		def draw(chart, width):
			left = 3 * line
			slot = (width - left) / max(1, len(points))
			wide = min(24, slot * 0.6)
			for value in sorted({0, (most + 1) // 2, most}):
				y = above + high - high * value / most
				chart.create_line(left, y, width, y, fill="#C2C2C2" if value == 0 else "#E7E7E7")
				chart.create_text(left - 8, y, text=str(value), anchor="e", fill=GRAY, font=face(9))
			for index, (day, counts) in enumerate(points):
				middle, y = left + slot * (index + 0.5), above + high
				for state in STACK:
					if counts[state]:
						tall = max(3, high * counts[state] / most)
						chart.create_rectangle(middle - wide / 2, y - tall + 1, middle + wide / 2, y - 1, fill=COLORS[state], outline="")
						y -= tall
				if index % 2:
					chart.create_text(middle, above + high + line, text=day.strftime("%b %d"), fill=GRAY, font=face(9))
				chart.target(left + slot * index, 0, left + slot * (index + 1), above + high, "%s\n%s" % (day.strftime("%b %d"), dashboard.words(counts)))
		Chart(parent, draw, above + high + 2 * line).pack(fill="x", padx=14, pady=(0, 12))

	# ------------------------------------------------------------ the list
	def buildList(self):
		self.listFrame = ttk.Frame(self.frame, padding=(20, 8, 6, 12))
		top = ttk.Frame(self.listFrame)
		top.pack(fill="x", pady=(0, 8), padx=(0, 14))
		self.find = tk.StringVar(self.root)
		ttk.Label(top, text="Find", style="Page.TLabel").pack(side="left")
		entry = ttk.Entry(top, textvariable=self.find, width=18)
		entry.pack(side="left", padx=(6, 12))
		Tip(entry, "Part of a name, an address, a block or an operating system.")
		self.find.trace_add("write", lambda *_: self.fill())
		self.state = ttk.Combobox(top, state="readonly", width=20, values=[ALL] + list(WORDS.values()))
		self.state.pack(side="left")
		self.state.bind("<<ComboboxSelected>>", lambda event: self.pickState())
		self.about = ttk.Label(top, style="Page.TLabel")
		self.about.pack(side="left", padx=12)
		self.allButton = ttk.Button(top, text="Show all", command=lambda: self.showList({}))
		self.removeButton = ttk.Button(top, text="Remove", command=self.remove, state="disabled")
		self.removeButton.pack(side="right")
		self.blockButton = ttk.Button(top, text="Put in a block", command=self.putInBlock, state="disabled")
		self.blockButton.pack(side="right", padx=8)
		Tip(self.removeButton, "Takes the marked systems off the list, for example when they're gone for good. Their saved checks stay.")
		Tip(self.blockButton, "Blocks are groups you name, such as Web servers or Branch office. Mark several systems with Ctrl or Shift.")
		body = ttk.Frame(self.listFrame)
		body.pack(fill="both", expand=True)
		self.table = ttk.Treeview(body, columns=("state", "system", "block", "checked"), show="headings", selectmode="extended")
		for key, label, width in (("state", "Result", 150), ("system", "System", 140), ("block", "Block", 100), ("checked", "Checked", 96)):
			self.table.heading(key, text=label, anchor="w", command=lambda key=key: self.sort(key))
			self.table.column(key, width=int(width * scale(self.root)))
		for state, color in INKS.items():
			self.table.tag_configure(state, foreground=color)
		scroll = ttk.Scrollbar(body, orient="vertical", command=self.table.yview)
		self.table.configure(yscrollcommand=scroll.set)
		self.table.pack(side="left", fill="y")
		scroll.pack(side="left", fill="y", padx=(0, 12))
		self.table.bind("<<TreeviewSelect>>", lambda event: self.pick())
		self.table.bind("<Control-a>", lambda event: self.table.selection_set(self.table.get_children()))
		self.detail = Scroller(body)
		self.detail.pack(side="left", fill="both", expand=True)
		self.cards = None

	def showList(self, filters):
		self.filters = filters
		self.charts.pack_forget()
		self.chartsButton.configure(style="TButton")
		self.listButton.configure(style="Main.TButton")
		self.scroll = self.detail
		self.listFrame.pack(fill="both", expand=True)
		self.state.set(WORDS.get(filters.get("state"), ALL))
		if self.find.get():
			# this fills the table as well
			self.find.set("")
		else:
			self.fill()

	def pickState(self):
		self.filters.pop("state", None)
		self.filters.update({"state": state for state, word in WORDS.items() if word == self.state.get()})
		self.fill()

	def shown(self):
		rows, f, text = self.rows, self.filters, self.find.get().strip().lower()
		if "state" in f:
			rows = [row for row in rows if row["state"] == f["state"]]
		if "group" in f:
			group, names, _ = f["group"]
			rows = [row for row in rows if systems.GROUPS[group](row) in names]
		if "gate" in f:
			rows = [row for row in rows if row["result"] and any(gate["name"] == f["gate"] and gate["status"] in (gates.RED, gates.WARNING) for gate in row["result"]["gates"])]
		if text:
			rows = [row for row in rows if text in " ".join((row["system"], row["address"], row["block"], row["result"]["os"] if row["result"] else "")).lower()]
		return rows

	def sort(self, key):
		"""A click on a heading sorts by it, a second click turns the order around."""
		self.order, self.backwards = key, self.order == key and not self.backwards
		self.fill()

	def sorted(self, rows):
		key = {
			"state": lambda row: systems.ORDER.index(row["state"]), "system": lambda row: row["system"].lower(), "block": lambda row: (not row["block"], row["block"].lower()),
			"checked": lambda row: systems.moment(row["result"]["time"]).timestamp() if row["result"] else 0,
		}[self.order]
		return sorted(rows, key=key, reverse=self.backwards)

	def fill(self):
		self.table.delete(*self.table.get_children())
		self.shownRows = {}
		rows = self.sorted(self.shown())
		for name, text in (("state", "Result"), ("system", "System"), ("block", "Block"), ("checked", "Checked")):
			self.table.heading(name, text=text + (("  \u25BC" if self.backwards else "  \u25B2") if name == self.order else ""))
		for row in rows[:MAX_CARDS_LISTED]:
			name = row["system"] + (" (%s)" % row["address"] if row["address"] and systems.short(row["address"]) != systems.short(row["system"]) else "")
			self.shownRows[self.table.insert("", "end", values=(WORDS[row["state"]], name, row["block"], row["result"]["time"][:10] if row["result"] else "Never"), tags=(row["state"],))] = row
		words = [self.filters["group"][2]] if "group" in self.filters else []
		words += [self.filters["gate"] + " fails"] if "gate" in self.filters else []
		self.about.configure(text="%d of %d%s" % (len(rows), len(self.rows), ": " + ", ".join(words) if words else ""))
		self.allButton.pack_forget()
		if len(rows) < len(self.rows):
			self.allButton.pack(side="left")
		if self.shownRows:
			self.table.selection_set(next(iter(self.shownRows)))
		else:
			self.pick()

	def pick(self):
		self.chosen = [self.shownRows[item] for item in self.table.selection() if item in self.shownRows]
		for button in (self.removeButton, self.blockButton):
			button.configure(state="normal" if self.chosen else "disabled")
		if self.cards:
			self.cards.destroy()
		self.cards = ttk.Frame(self.detail.inside)
		self.cards.pack(fill="x", padx=(0, 12))
		self.detail.canvas.yview_moveto(0)
		if len(self.chosen) != 1:
			if self.chosen:
				ttk.Label(self.cards, text="%s marked" % gates.plural(len(self.chosen), "system"), style="Head.TLabel").pack(anchor="w")
			return
		row, result = self.chosen[0], self.chosen[0]["result"]
		box = tk.Frame(self.cards, background=CARD, highlightthickness=1, highlightbackground=LINE)
		box.pack(fill="x", pady=(0, 8))
		tk.Label(box, text=row["system"], background=CARD, foreground=INK, font=face(14, "bold")).pack(anchor="w", padx=14, pady=(10, 0))
		lines = []
		if row["unreached"]:
			lines.append("Couldn't be checked on %s: %s" % (row["unreached"]["time"][:16].replace("T", " "), row["unreached"]["error"]))
		if result:
			lines += [result["os"], "Checked %s%s" % (result["time"][:16].replace("T", " "), certificate.reached(result))]
			if row["unreached"]:
				lines.append("Below is what that check found.")
		else:
			lines.append("It was never checked.")
		if row["last_passed"]:
			lines.append("Last passed %s" % row["last_passed"][:16].replace("T", " "))
		follow(tk.Label(box, text="\n".join(lines), background=CARD, foreground=INK, justify="left", anchor="w")).pack(fill="x", padx=14, pady=(0, 10))
		for gate in (result or {"gates": []})["gates"]:
			Card(self.cards, gate["name"], gate["severity"], gate["why"], gate)

	# ------------------------------------------------------------ changes
	def putInBlock(self):
		names = sorted({row["block"] for row in self.rows if row["block"]} | {name for name, _ in self.ini["blocks"]}, key=str.lower)
		name = simpledialog.askstring(TITLE, "Which block do %s belong to?%s\n\nLeave it empty to take them out." % ("these %d systems" % len(self.chosen) if len(self.chosen) > 1 else "this one", "\n\nYou have: " + ", ".join(names[:20]) if names else ""), initialvalue=self.chosen[0]["chosen"], parent=self.root)
		if name is None:
			return
		rows = self.chosen
		self.group, self.groupChoice = "Block", tk.StringVar(self.root, "Block")
		self.work("Saving", lambda: systems.setBlock(self.ini, rows, name), lambda _: self.load())

	def remove(self):
		rows = self.chosen
		if messagebox.askyesno(TITLE, "Take %s off the list?\n\nThe saved checks under Past checks stay. Check it again and it's back." % (rows[0]["system"] if len(rows) == 1 else "%d systems" % len(rows)), default="no", parent=self.root):
			self.work("Removing", lambda: [systems.remove(self.ini, row) for row in rows], lambda _: self.load())

	def add(self):
		folder = filedialog.askdirectory(parent=self.root, title="A folder with saved checks", mustexist=True)
		if folder:
			self.work("Adding the reports in %s" % folder, lambda: systems.addReports(self.ini, folder), lambda found: self.load("%s added.%s" % (gates.plural(found[0], "report"), " %s couldn't be read." % gates.plural(found[1], "file") if found[1] else "")))

	def export(self):
		folder = filedialog.askdirectory(parent=self.root, title="Where should the reports go?", mustexist=True)
		if not folder:
			return
		there = [name for name in dashboard.REPORTS if (Path(folder) / name).exists()]
		if there and not messagebox.askyesno(TITLE, "That folder already has %s.\n\nReplace them?" % ", ".join(there), default="no", parent=self.root):
			return
		rows = self.rows

		def done(paths):
			self.say("Saved in %s: %s" % (folder, ", ".join(path.name for path in paths)))
			if messagebox.askyesno(TITLE, "The reports are saved. They list what's wrong with your systems, so share them only with people who need them.\n\nOpen the dashboard page now?", parent=self.root):
				webbrowser.open(paths[0].resolve().as_uri())
		self.work("Writing the reports", lambda: dashboard.export(rows, folder, force=True), done)

	def mayLeave(self):
		return True

	def leave(self):
		self.onClose(False)
