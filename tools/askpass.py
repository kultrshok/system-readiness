#!/usr/bin/env python3
# askpass: shows ssh's own question (a password, a new system's identity key) in a small window and hands the answer to ssh.
import sys
import tkinter as tk
from tkinter import ttk


def main():
	question = " ".join(sys.argv[1:]) or "Password:"
	answer = []
	root = tk.Tk()
	root.title("System Readiness: sign in")
	frame = ttk.Frame(root, padding=18)
	frame.pack()
	ttk.Label(frame, text=question, wraplength=460, justify="left").pack(anchor="w")
	entry = ttk.Entry(frame, width=48, show="" if "yes/no" in question else "*")
	entry.pack(fill="x", pady=12)
	entry.focus_force()

	def done(event=None):
		answer.append(entry.get())
		root.destroy()

	ttk.Button(frame, text="OK", command=done).pack(side="right")
	ttk.Button(frame, text="Cancel", command=root.destroy).pack(side="right", padx=8)
	root.bind("<Return>", done)
	root.bind("<Escape>", lambda event: root.destroy())
	root.mainloop()
	if not answer:
		return 1
	print(answer[0])
	return 0


if __name__ == "__main__":
	sys.exit(main())
