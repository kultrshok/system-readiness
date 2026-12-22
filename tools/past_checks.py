#!/usr/bin/env python3
# past_checks: the screen with every saved run, by machine. Opens inside the main window.
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import certificate
import crash_log
import gates
import history
from widgets import CARD, INK, LINE, Card, Scroller, Tip, face, follow, scale

TITLE = "Past checks"


def savePdf(root, result, data):
	"""Ask where to put a PDF and write it. Returns the path, or None."""
	folder = Path.home() / "Downloads"
	path = filedialog.asksaveasfilename(
		parent=root, title="Save PDF", initialdir=str(folder if folder.is_dir() else Path.home()),
		initialfile=certificate.fileName(result), defaultextension=".pdf", filetypes=[("PDF", "*.pdf")])
	if not path:
		return None
	try:
		return certificate.write(data, path)
	except OSError as error:
		crash_log.record("A PDF couldn't be saved", error)
		messagebox.showerror(TITLE, "The PDF couldn't be saved there: %s" % error, parent=root)
		return None


class PastChecks:
	def __init__(self, root, onClose):
		self.root, self.onClose = root, onClose
		self.shown, self.string = None, ""
		self.frame = ttk.Frame(root)
		bar = ttk.Frame(self.frame, padding=(20, 14, 20, 6))
		bar.pack(fill="x")
		self.pdfButton = ttk.Button(bar, text="Save certificate", command=self.savePdf, state="disabled")
		self.pdfButton.pack(side="left")
		self.copyButton = ttk.Button(bar, text="Copy as text", command=self.copy, state="disabled")
		self.copyButton.pack(side="left", padx=8)
		folder = ttk.Button(bar, text="Folder", command=self.openFolder)
		folder.pack(side="right")
		load = ttk.Button(bar, text="File", command=self.openFile)
		load.pack(side="right", padx=8)
		paste = ttk.Button(bar, text="Copied text", command=self.paste)
		paste.pack(side="right")
		ttk.Label(bar, text="Open from", style="Page.TLabel").pack(side="right", padx=(0, 8))
		Tip(folder, "Shows every report in another folder, such as the share that Group Policy runs write to.")
		Tip(self.pdfButton, "Saves the PDF from this run: the original certificate, or the fix list if it didn't pass.")
		Tip(self.copyButton, "Copies this whole run, certificate included, as one line of base64 text. Paste it into a ticket and open it again later.")
		Tip(paste, "Copied a check from a ticket or another machine? This opens whatever is on the clipboard.")
		Tip(load, "Opens a saved check from another machine's history folder.")
		self.status = ttk.Label(self.frame, style="Page.TLabel", padding=(20, 0))
		self.status.pack(fill="x")
		body = ttk.Frame(self.frame, padding=(20, 8, 6, 12))
		body.pack(fill="both", expand=True)
		self.table = ttk.Treeview(body, columns=("machine", "when", "verdict"), show="headings", selectmode="browse")
		for key, label, width in (("machine", "System", 130), ("when", "Checked", 150), ("verdict", "Result", 80)):
			self.table.heading(key, text=label, anchor="w")
			self.table.column(key, width=int(width * scale(root)))
		self.table.tag_configure("passed", foreground="#15803D")
		self.table.tag_configure("blocked", foreground="#B91C1C")
		self.table.pack(side="left", fill="y", padx=(0, 14))
		self.table.bind("<<TreeviewSelect>>", lambda event: self.pick())
		self.scroll = Scroller(body)
		self.scroll.pack(side="left", fill="both", expand=True)
		self.cards = None
		root.bind("<Escape>", lambda event: self.leave())
		self.frame.bind("<Destroy>", lambda event: root.unbind("<Escape>") if event.widget is self.frame else None)
		self.fill()

	def fill(self, folder=None):
		self.table.delete(*self.table.get_children())
		self.rows = {}
		for path, result, pdf in history.listAll(folder):
			when = datetime.fromisoformat(result["time"]).strftime("%Y-%m-%d %H:%M")
			item = self.table.insert("", "end", values=((result["system"] + (" (sim)" if result["simulated"] else "")), when, "Passed" if result["passed"] else "Blocked"), tags=("passed" if result["passed"] else "blocked",))
			self.rows[item] = (path, result, pdf)
		self.status.configure(text="%s saved in %s" % (gates.plural(len(self.rows), "check"), folder or " and ".join(str(f) for f in history.folders() if f.is_dir())) if self.rows else "There are no saved checks in %s." % folder if folder else "Nothing here yet. Every run you do gets saved by itself.")
		if self.rows:
			self.table.selection_set(next(iter(self.rows)))

	def pick(self):
		chosen = self.table.selection()
		if not chosen:
			return
		path, result, pdf = self.rows[chosen[0]]
		try:
			self.show(result, pdf, history.read(path).strip())
		except history.RecordError as error:
			messagebox.showerror(TITLE, str(error), parent=self.root)

	def show(self, result, pdf, string):
		self.shown, self.string = (result, pdf), string
		if self.cards:
			self.cards.destroy()
		self.cards = ttk.Frame(self.scroll.inside)
		self.cards.pack(fill="x", padx=(0, 12))
		self.scroll.canvas.yview_moveto(0)
		box = tk.Frame(self.cards, background=CARD, highlightthickness=1, highlightbackground=LINE)
		box.pack(fill="x", pady=(0, 8))
		tk.Label(box, text=result["system"], background=CARD, foreground=INK, font=face(14, "bold")).pack(anchor="w", padx=14, pady=(10, 0))
		follow(tk.Label(box, text="%s\nChecked %s%s" % (result["os"], result["time"][:16].replace("T", " "), certificate.reached(result)), background=CARD, foreground=INK, justify="left", anchor="w")).pack(fill="x", padx=14, pady=(0, 10))
		for gate in result["gates"]:
			Card(self.cards, gate["name"], gate["severity"], gate["why"], gate)
		self.pdfButton.configure(state="normal", text="Save certificate" if pdf else "Save fix list")
		self.copyButton.configure(state="normal")

	def openString(self, string):
		try:
			result, pdf = history.decode(string)
		except history.RecordError as error:
			crash_log.record("A record couldn't be opened", error)
			messagebox.showerror(TITLE, str(error), parent=self.root)
			return
		self.table.selection_set(())
		self.show(result, pdf, "".join(string.split()))
		self.status.configure(text="Opened a check of %s. It isn't added to the list." % result["system"])

	def paste(self):
		try:
			string = self.root.clipboard_get()
		except tk.TclError:
			messagebox.showinfo(TITLE, "There's no text on the clipboard. Copy the check first, then press this again.", parent=self.root)
			return
		self.openString(string)

	def openFolder(self):
		folder = filedialog.askdirectory(parent=self.root, title="Open a folder with reports", mustexist=True)
		if folder:
			self.fill(folder)

	def openFile(self):
		path = filedialog.askopenfilename(parent=self.root, title="Open a saved check", filetypes=[("Saved check", "*.txt"), ("All files", "*")])
		if not path:
			return
		try:
			string = history.read(path)
		except history.RecordError as error:
			messagebox.showerror(TITLE, str(error), parent=self.root)
			return
		self.openString(string)

	def copy(self):
		self.root.clipboard_clear()
		self.root.clipboard_append(self.string)
		self.status.configure(text="Copied, %s characters. It's packed, not encrypted: anyone who has it can read it." % format(len(self.string), ","))

	def savePdf(self):
		result, pdf = self.shown
		path = savePdf(self.root, result, pdf or certificate.fixList(result))
		if path:
			self.status.configure(text="Saved: %s" % path)

	def mayLeave(self):
		return True

	def leave(self):
		self.onClose(False)
