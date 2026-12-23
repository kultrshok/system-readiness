#!/usr/bin/env python3
# device_shell: talks to the command line of a network device over ssh, the way a person would: wait for the prompt, type, read.
"""Most network devices cannot run a program for us, so there is no helper on the other side as in remote.py.
What is typed comes from platforms.py. Whatever a person puts in a gate has to get through onlyLooks() first.
"""

import os
import queue
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

import crash_log
import remote
from system_access import ConnectionLost, MAX_OUTPUT

# colors, cursor moves and window titles
CONTROL = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][A-Z0-9]|\x1b[ -/]*[0-~]|[\x00\x07\x0e\x0f]")
PROMPT = re.compile(r"[\w<\[(~][\w.@:/()\[\]<>~+* |-]{0,120}[>#$%\]] ?")
MORE = re.compile(r"[<(\[]?-{2,}\s*\(?\s*more\s*\)?\s*(?:\d+%)?[^\n]{0,60}$|\(more\)[^\n]{0,20}$|^lines \d+-\d+[^\n]*$|press any key to continue[^\n]*$", re.IGNORECASE)
# no pipes, redirects, quotes or line ends: with one of those a harmless word can write a file
LOOKS = re.compile(r"(?:show|get|display|diagnose sys ntp status|list) ?[\w ./:,_-]{0,200}")
WRITES = re.compile(r"\b(?:redirect|tee|append|save|file|copy|out|output)\b", re.IGNORECASE)


def onlyLooks(command):
	return LOOKS.fullmatch(command) is not None and WRITES.search(command) is None


def clean(text):
	"""Output without colors, erased text and other leftovers of a screen."""
	text = CONTROL.sub("", text.replace("\r\n", "\n"))
	lines = []
	for line in text.split("\n"):
		# a pager wipes its own line by going back to the start of it
		parts = [part for part in line.split("\r")]
		line = next((part for part in reversed(parts) if part.strip()), "")
		out = []
		for char in line if "\b" in line else ():
			if char != "\b":
				out.append(char)
			elif out:
				out.pop()
		lines.append(("".join(out) if "\b" in line else line).rstrip())
	return "\n".join(lines)


class Terminal:
	"""An ssh program with a screen on the other side. Same start and errors as remote.Channel."""
	QUIET = 0.7

	def __init__(self, args, echo=False, **options):
		self.parts, self.errors, self.prompt, self.lock = queue.Queue(), [], "", threading.Lock()
		try:
			self.process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, **options)
		except OSError as error:
			crash_log.record("The connection program could not be started", error)
			raise remote.ConnectError("%s could not be started (%s)." % (Path(args[0]).name, type(error).__name__)) from error

		def answers():
			with self.process.stdout as source:
				while block := os.read(source.fileno(), 65536):
					self.parts.put(block)
			self.parts.put(None)

		def troubles():
			with self.process.stderr as lines:
				for line in lines:
					line = line.decode("utf-8", "replace").rstrip()
					self.errors = (self.errors + [line])[-40:]
					if echo and line:
						print(line, file=sys.stderr)

		self.helper = threading.Thread(target=troubles, daemon=True)
		self.helper.start()
		threading.Thread(target=answers, daemon=True).start()

	def type(self, text):
		try:
			self.process.stdin.write(text.encode("utf-8"))
			self.process.stdin.flush()
		except (OSError, ValueError) as error:
			raise ConnectionLost("The connection to the device is gone.") from error

	def read(self, timeout):
		"""The next piece of output, None when nothing came in time."""
		try:
			block = self.parts.get(timeout=max(0.01, timeout))
		except queue.Empty:
			return None
		if block is None:
			self.parts.put(None)
			self.helper.join(2)
			raise ConnectionLost("The connection to the device ended.")
		return block

	def until(self, done, timeout):
		"""Collect output until done(last line, whole text) and nothing more comes. Pages are turned on the way."""
		end, raw, quiet, turned = time.monotonic() + timeout, b"", False, 0
		while time.monotonic() < end:
			block = self.read(0.15 if quiet else min(self.QUIET, end - time.monotonic()))
			if block is not None:
				raw += block
				if len(raw) > MAX_OUTPUT:
					self.close()
					raise ConnectionLost("The device sent more than fits.")
			# a prompt can only be at the very end, so the rest need not be cleaned each time
			tail = clean(raw[-600:].decode("utf-8", "replace")).split("\n")[-1]
			if MORE.search(tail) and len(raw) > turned:
				turned = len(raw)
				self.type(" ")
				quiet = False
			elif quiet and block is None:
				return clean(raw.decode("utf-8", "replace"))
			else:
				quiet = done(tail, block is None)
		self.close()
		raise ConnectionLost("The device stopped answering, or its prompt was not recognized.")

	def begin(self, setup, timeout):
		"""Find the prompt, then type the setup lines. Devices without a prompt we know end here."""
		self.until(self.looksReady, timeout)
		# the last line of a welcome text can look like a prompt. A real one comes back after an empty line
		self.newPrompt()
		for line in setup:
			self.ask(line)

	@staticmethod
	def looksReady(tail, still):
		return still and PROMPT.fullmatch(tail) is not None

	def newPrompt(self):
		self.type("\n")
		self.prompt = self.until(self.looksReady, 30).rstrip().split("\n")[-1].strip()

	def same(self, line):
		"""Whether a line is the prompt. Its middle can change, for example when a firewall goes from active to passive."""
		line = line.strip()
		return line == self.prompt or (PROMPT.fullmatch(line) is not None and line[-1] == self.prompt[-1] and line[:6] == self.prompt[:6] and line.count(" ") == self.prompt.count(" "))

	def ask(self, command, timeout=90):
		with self.lock:
			self.type(command + "\n")
			text = self.until(lambda tail, still: self.same(tail), timeout)
			lines = text.split("\n")
			lines = lines[:-1] if lines and self.same(lines[-1]) else lines
			if lines and command[:20].strip() in lines[0]:
				lines = lines[1:]
			# Junos shows its role in a line of its own above the prompt
			while lines and (not lines[-1].strip() or re.fullmatch(r"\{[\w:.-]+\}(?:\[edit\])?", lines[-1].strip())):
				lines.pop()
			return "\n".join(lines).strip("\n")

	def alive(self):
		return self.process.poll() is None

	def close(self):
		try:
			self.process.stdin.close()
		except OSError:
			pass
		try:
			self.process.wait(1)
		except subprocess.TimeoutExpired:
			self.process.kill()
