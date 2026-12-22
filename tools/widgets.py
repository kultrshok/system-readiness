#!/usr/bin/env python3
# widgets: the look, and the parts every screen shares: scrolling, hover help, yes/no buttons and gate cards.
import tkinter as tk
import webbrowser
from tkinter import font as tkfont, ttk

import crash_log
import gates

NAVY, INK, GRAY, LINE, PAGE, CARD, LINK = "#1F3A5F", "#1F2937", "#4B5563", "#D1D5DB", "#F3F4F6", "#FFFFFF", "#1D4ED8"
STATUS = {
	gates.PASS: ("PASS", "#15803D"), gates.WARNING: ("WARNING", "#B45309"), gates.RED: ("BLOCKED", "#B91C1C"),
	gates.NA: ("N/A", "#6B7280"), None: ("NOT RUN", "#6B7280"),
}
NAV = "#14283F"
MAX_SHOWN = 60
TIP_DELAY = 450


def face(size, *style):
	"""The window's own font in another size."""
	return (tkfont.nametofont("TkDefaultFont").actual("family"), size, *style)


def scale(root):
	"""How much larger than normal this screen draws text. Sizes in pixels have to grow with it."""
	return max(1.0, float(root.tk.call("tk", "scaling")) / 1.3334)


def lineHeight(root, size=10):
	return tkfont.Font(root, face(size)).metrics("linespace")


def styles(root):
	style = ttk.Style(root)
	style.theme_use("clam")
	family = "Segoe UI" if root.tk.call("tk", "windowingsystem") == "win32" else "DejaVu Sans"
	for name in ("TkDefaultFont", "TkTextFont", "TkMenuFont"):
		tkfont.nametofont(name, root).configure(family=family, size=10)
	style.configure(".", font=(family, 10), background=PAGE, foreground=INK)
	style.configure("Card.TFrame", background=CARD)
	style.configure("Card.TLabel", background=CARD)
	style.configure("Dim.TLabel", background=CARD, foreground=GRAY)
	style.configure("Page.TLabel", background=PAGE, foreground=GRAY)
	style.configure("Head.TLabel", background=PAGE, foreground=NAVY, font=(family, 12, "bold"))
	style.configure("Part.TLabel", background=CARD, font=(family, 10, "bold"))
	style.configure("Name.TLabel", background=CARD, font=(family, 11, "bold"))
	style.configure("TButton", width=-1, padding=(12, 6), background="#E5E7EB", bordercolor=LINE, relief="flat")
	style.map("TButton", background=[("active", "#D1D5DB"), ("disabled", "#F3F4F6")], foreground=[("disabled", "#6B7280")])
	style.configure("Main.TButton", background=NAVY, foreground="#FFFFFF", bordercolor=NAVY)
	style.map("Main.TButton", background=[("disabled", "#6B7280"), ("active", "#2B4F80")], foreground=[("disabled", "#FFFFFF")])
	style.configure("Light.TButton", background="#FFFFFF", foreground=NAVY, bordercolor="#FFFFFF")
	# the screens along the top: the open one looks like the page it belongs to
	style.configure("Nav.TButton", background=NAV, foreground="#FFFFFF", bordercolor=NAV, lightcolor=NAV, darkcolor=NAV, padding=(16, 9))
	style.map("Nav.TButton", background=[("disabled", NAV), ("active", "#2B4F80")], foreground=[("disabled", "#9CA3AF")])
	style.configure("Open.Nav.TButton", background=PAGE, foreground=NAVY, bordercolor=PAGE, lightcolor=PAGE, darkcolor=PAGE, font=(family, 10, "bold"))
	style.map("Open.Nav.TButton", background=[("disabled", PAGE), ("active", PAGE)], foreground=[("disabled", NAVY)])
	# whoever works with the keyboard has to see where they are
	for name, ring in (("TButton", INK), ("Main.TButton", "#FFFFFF"), ("Light.TButton", NAVY), ("Nav.TButton", "#FFFFFF"), ("Open.Nav.TButton", NAVY)):
		style.configure(name, focuscolor=ring)
		# a solid frame as well: the dotted line alone is easy to miss
		style.map(name, relief=[("focus", "raised")], **{part: [("focus", "#F2B134" if ring == "#FFFFFF" else ring)] for part in ("bordercolor", "lightcolor", "darkcolor")})
	root.bind_class("TButton", "<Return>", lambda event: event.widget.invoke())
	style.configure("Treeview", background=CARD, fieldbackground=CARD, foreground=INK, bordercolor=LINE, lightcolor=CARD, darkcolor=CARD, rowheight=lineHeight(root) + 12)
	style.map("Treeview", background=[("selected", "#BFD3EC")], foreground=[("selected", INK)])
	style.configure("Treeview.Heading", background="#E5E7EB", foreground=INK, bordercolor=LINE, lightcolor="#E5E7EB", darkcolor="#E5E7EB", relief="flat", padding=(6, 6), font=(family, 10, "bold"))
	style.map("Treeview.Heading", background=[("active", "#D1D5DB")])
	style.configure("Choice.Toolbutton", background="#E5E7EB", foreground=INK, bordercolor="#8B93A0", lightcolor="#E5E7EB", darkcolor="#E5E7EB", focuscolor=INK, anchor="center", padding=(12, 5))
	style.map("Choice.Toolbutton", background=[("selected", NAVY), ("active", "#D1D5DB")], foreground=[("selected", "#FFFFFF")], lightcolor=[("selected", NAVY)], darkcolor=[("selected", NAVY)], bordercolor=[("selected", NAVY)], focuscolor=[("selected", "#FFFFFF")], relief=[])
	for name in ("TEntry", "TCombobox"):
		style.configure(name, padding=5, bordercolor="#8B93A0", lightcolor=CARD, darkcolor=CARD)
		style.map(name, bordercolor=[("focus", LINK)], lightcolor=[("focus", LINK)])
	style.map("TCombobox", fieldbackground=[("readonly", CARD)], selectbackground=[("readonly", CARD)], selectforeground=[("readonly", INK)])
	style.configure("TScrollbar", background="#D1D5DB", troughcolor=PAGE, bordercolor=PAGE, lightcolor="#D1D5DB", darkcolor="#D1D5DB", arrowcolor=GRAY, relief="flat", gripcount=0)
	style.configure("TProgressbar", background=NAVY, troughcolor="#E5E7EB", bordercolor=PAGE)
	return family


class Scroller(ttk.Frame):
	"""A frame that scrolls up and down. Put things in .inside."""

	def __init__(self, parent):
		super().__init__(parent)
		self.canvas = tk.Canvas(self, background=PAGE, highlightthickness=0)
		bar = ttk.Scrollbar(self, orient="vertical", command=self.canvas.yview)
		self.inside = ttk.Frame(self.canvas)
		self.canvas.configure(yscrollcommand=bar.set)
		bar.pack(side="right", fill="y")
		self.canvas.pack(side="left", fill="both", expand=True)
		item = self.canvas.create_window(0, 0, window=self.inside, anchor="nw")
		self.inside.bind("<Configure>", lambda event: self.canvas.configure(scrollregion=self.canvas.bbox("all")))
		self.canvas.bind("<Configure>", lambda event: self.canvas.itemconfigure(item, width=event.width))

	def wheel(self, event):
		if self.inside.winfo_height() > self.canvas.winfo_height():
			up = event.num == 4 or event.delta > 0
			self.canvas.yview_scroll(-2 if up else 2, "units")


def follow(label, margin=0):
	"""Let a label wrap at whatever width it gets."""
	label.bind("<Configure>", lambda event: label.configure(wraplength=max(120, event.width - margin)))
	return label


class YesNo(tk.Frame):
	def __init__(self, parent, variable):
		super().__init__(parent, background=CARD)
		for value in ("yes", "no"):
			ttk.Radiobutton(self, text=value.capitalize(), value=value, variable=variable, style="Choice.Toolbutton", width=6).pack(side="left", padx=(0, 4))


class Tip:
	"""Hover help: rest the mouse on a widget and a short explanation appears beside it."""

	def __init__(self, widget, text):
		self.widget, self.text, self.box, self.timer = widget, text, None, None
		widget.bind("<Enter>", self.wait, add="+")
		for name in ("<Leave>", "<ButtonPress>", "<Destroy>"):
			widget.bind(name, self.hide, add="+")

	def wait(self, event=None):
		self.hide()
		self.timer = self.widget.after(TIP_DELAY, self.show)

	def show(self):
		self.timer = None
		if self.box or not self.widget.winfo_viewable():
			return
		self.box = tk.Toplevel(self.widget)
		self.box.wm_overrideredirect(True)
		tk.Label(self.box, text=self.text, background="#111827", foreground="#FFFFFF", justify="left", wraplength=360, padx=10, pady=7).pack()
		self.box.update_idletasks()
		wide, high = self.box.winfo_reqwidth(), self.box.winfo_reqheight()
		x = min(self.widget.winfo_rootx() + 12, self.widget.winfo_screenwidth() - wide - 8)
		y = self.widget.winfo_rooty() + self.widget.winfo_height() + 6
		if y + high > self.widget.winfo_screenheight() - 8:
			y = self.widget.winfo_rooty() - high - 6
		self.box.wm_geometry("+%d+%d" % (max(4, x), max(4, y)))

	def hide(self, event=None):
		if self.timer:
			self.widget.after_cancel(self.timer)
			self.timer = None
		if self.box:
			self.box.destroy()
			self.box = None


def openLink(address):
	# only web addresses: a saved record from somewhere else could carry anything
	if address.startswith(("https://", "http://")):
		try:
			webbrowser.open(address)
		except webbrowser.Error as error:
			crash_log.record("The browser couldn't be opened", error)


MEANING = {
	gates.PASS: "This gate passed.", gates.WARNING: "Worth fixing, but it doesn't stop the certificate. It gets printed on it.",
	gates.RED: "This stops the certificate. Fix it, then run the checks again.", gates.NA: "This gate isn't for this kind of system.",
	None: "Not checked yet. Press Run checks.",
}


class Card:
	"""One gate with its result: why it failed, how to fix it and where to read more. Blocked gates start opened."""

	def __init__(self, parent, name, severity, why, result=None):
		self.open, self.result, self.name, self.why = False, result, name, why
		self.frame = tk.Frame(parent, background=CARD, highlightthickness=1, highlightbackground=LINE)
		self.frame.pack(fill="x", pady=(0, 8))
		status = result["status"] if result else None
		word, ink = STATUS[status]
		chip = tk.Label(self.frame, text=word, background=ink, foreground="#FFFFFF", width=10, font=face(9, "bold"))
		chip.pack(side="left", fill="y")
		Tip(chip, MEANING[status])
		body = ttk.Frame(self.frame, style="Card.TFrame", padding=(14, 10))
		body.pack(side="left", fill="both", expand=True)
		self.top = ttk.Frame(body, style="Card.TFrame")
		self.top.pack(fill="x")
		title = ttk.Label(self.top, text=name, style="Name.TLabel")
		title.pack(side="left")
		if why:
			Tip(title, why)
		self.details = None
		if result:
			follow(ttk.Label(body, text=result["summary"], style="Card.TLabel")).pack(fill="x", pady=(4, 0))
			if result["findings"]:
				self.details = ttk.Frame(body, style="Card.TFrame")
				self.button = ttk.Button(self.top, command=self.toggle)
				self.button.pack(side="right")
				Tip(self.button, "What was found, why it matters and how to fix it.")
				if status in (gates.RED, gates.WARNING):
					copy = ttk.Button(self.top, text="Copy steps", command=self.copy)
					copy.pack(side="right", padx=(0, 8))
					Tip(copy, "Copies the reason, the steps and the links, ready to paste into a ticket or a mail.")
				self.label()
				if status == gates.RED:
					self.toggle()
		# a gate that failed says so by itself, and its buttons need the room
		if status not in (gates.RED, gates.WARNING):
			ttk.Label(self.top, text="   " + ("red if it fails" if severity == gates.RED else "warning if it fails"), style="Dim.TLabel").pack(side="left")

	def label(self):
		self.button.configure(text="Hide" if self.open else "How to fix it" if self.result["status"] in (gates.RED, gates.WARNING) else "Details")

	def line(self, text, style="Card.TLabel", indent=0, above=0):
		follow(ttk.Label(self.details, text=text, style=style)).pack(fill="x", padx=(indent, 0), pady=(above, 0))

	def toggle(self):
		self.open = not self.open
		self.label()
		if not self.open:
			self.details.pack_forget()
			return
		if not self.details.winfo_children():
			self.fill()
		self.details.pack(fill="x")

	def fill(self):
		if self.why and self.result["status"] in (gates.RED, gates.WARNING):
			self.line("Why it matters", "Part.TLabel", above=10)
			self.line(self.why)
		shown = self.result["findings"][:MAX_SHOWN]
		for finding in shown:
			word = {gates.RED: "Blocks", gates.WARNING: "Warning", gates.NOTE: "Note"}[finding["severity"]]
			self.line("%s: %s" % (word, finding["text"]), "Part.TLabel" if finding["severity"] != gates.NOTE else "Card.TLabel", above=12)
			lines = finding["items"][:MAX_SHOWN // 4]
			if len(finding["items"]) > len(lines):
				lines = lines + ["and %d more" % (len(finding["items"]) - len(lines))]
			for text in lines:
				self.line("\u2022 " + text, "Dim.TLabel", 12)
			if finding["fix"]:
				self.line("How to fix it", "Card.TLabel", above=6)
			for number, text in enumerate(finding["fix"], 1):
				self.line("%d.  %s" % (number, text), "Card.TLabel", 12, 2)
			for label, address in finding["links"]:
				link = tk.Label(self.details, text=label, background=CARD, foreground=LINK, cursor="hand2", anchor="w", font=face(10, "underline"), takefocus=True, highlightthickness=1, highlightbackground=CARD, highlightcolor=LINK)
				link.pack(anchor="w", padx=(12, 0), pady=(2, 0))
				for name in ("<Button-1>", "<Return>"):
					link.bind(name, lambda event, address=address: openLink(address))
				Tip(link, "Opens in your browser: " + address)
		if len(self.result["findings"]) > MAX_SHOWN:
			self.line("%d more aren't shown here. Copy steps and Save fix list have them all." % (len(self.result["findings"]) - MAX_SHOWN), above=8)

	def copy(self):
		self.frame.clipboard_clear()
		self.frame.clipboard_append(gates.explain(self.result))
