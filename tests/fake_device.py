#!/usr/bin/env python3
# fake_device: a simulated network device on the other end of a terminal. The tests start it in place of ssh.
"""python fake_device.py <scenario.json> [prompt] [the line that turns paging off]"""

import json
import os
import sys

PAGE = 20


def main():
	with open(sys.argv[1], encoding="utf-8") as source:
		commands = json.load(source)["commands"]
	prompt = sys.argv[2] if len(sys.argv) > 2 else "switch#"
	plain = sys.argv[3] if len(sys.argv) > 3 else "terminal length 0"
	if os.isatty(0):
		import tty
		tty.setraw(0)
	paging = True

	def say(text):
		os.write(1, text.replace("\n", "\r\n").encode("utf-8"))

	def key():
		found = os.read(0, 1)
		if not found:
			sys.exit(0)
		return found.decode("latin-1")

	# a welcome text with a line that looks like a prompt
	say("\n*** Authorized use only ***\nlab> not a prompt\nnotice>\n\n" + prompt)
	typed = ""
	while True:
		char = key()
		if char not in "\r\n":
			say(char)
			typed += char
			continue
		say("\n")
		command, typed = typed.strip(), ""
		if command == plain:
			paging = False
		elif command == "drop":
			return
		elif command:
			lines = commands.get(command, "" if command.startswith(("terminal ", "set cli ", "no page")) else "          ^\n% Invalid input detected at '^' marker.\n").split("\n")
			for number, line in enumerate(lines, 1):
				if paging and number % PAGE == 0:
					say(" --More-- ")
					while key() != " ":
						pass
					say("\r          \r")
				# colors and a wiped word, as some makes send them
				say("\x1b[0m" + line + "\x1b[K\n")
		say(prompt)


main()
