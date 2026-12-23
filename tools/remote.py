#!/usr/bin/env python3
# remote: checks another system by host name or IP address, over SSH or PowerShell remoting. Nothing is copied to it.
"""One connection per system: a small shell runs on the other side, gets one read-only question per line and answers in base64.
Signing in is left to ssh and to Windows. This tool never sees, asks for or stores a password, except for ssh's own question
in a window on Linux (askpass.py), which goes straight to ssh.
"""

import base64
import json
import os
import queue
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import crash_log
import system_access
from system_access import ConnectionLost, MAX_OUTPUT, MAX_READ, RealSystem, UNINSTALL

HOST = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9._-]{0,252})|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]+(?:%[A-Za-z0-9]+)?")
USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@\\$ -]{0,103}")
SIGN_IN = 300
REMOTE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"


class ConnectError(Exception):
	"""Why the other system cannot be checked and what to do about it, worded for the person."""


def splitTarget(text):
	"""(host, port or None, user or "") from host, user@host, host:port or [ipv6]:port."""
	text = text.strip()
	user, mark, host = text.rpartition("@")
	port = None
	found = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", host) or re.fullmatch(r"([^:]+):(\d+)", host)
	if found:
		host, port = found.group(1), int(found.group(2)) if found.group(2) else None
	if not HOST.fullmatch(host) or (port is not None and not 0 < port < 65536):
		raise ConnectError("\"%s\" is not a host name or IP address. Use a form like web01, web01.example.com or 192.0.2.10." % text[:80])
	return host, port, checkUser(user) if mark else ""


def checkUser(user):
	user = user.strip()
	if user and not USER.fullmatch(user):
		raise ConnectError("That user name has characters that do not belong in one.")
	return user


# ------------------------------------------------------------ the line to the other system
class Channel:
	"""A running program that takes one line and answers with marked lines. Everything unmarked (a login banner) is skipped."""

	def __init__(self, args, echo=False, **options):
		self.lines, self.errors, self.count, self.lock = queue.Queue(), [], 0, threading.Lock()
		try:
			self.process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **options)
		except OSError as error:
			crash_log.record("The connection program could not be started", error)
			raise ConnectError("%s could not be started (%s)." % (Path(args[0]).name, type(error).__name__)) from error

		def answers():
			with self.process.stdout as lines:
				for line in lines:
					self.lines.put(line.decode("utf-8", "replace").strip())
			self.lines.put(None)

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

	def begin(self, ready, timeout):
		"""Prove that the shell on the other side works: `ready` is a line it has to answer."""
		self.send(ready)
		self.wait("@@ready", timeout)

	def send(self, line):
		try:
			self.process.stdin.write(line.encode("utf-8") + b"\n")
			self.process.stdin.flush()
		except (OSError, ValueError) as error:
			raise ConnectionLost("The connection to the other system is gone.") from error

	def wait(self, mark, timeout):
		"""The rest of the first line that starts with the mark."""
		end = time.monotonic() + timeout
		while True:
			try:
				line = self.lines.get(timeout=max(0.01, end - time.monotonic()))
			except queue.Empty:
				self.close()
				raise ConnectionLost("The other system stopped answering.") from None
			if line is None:
				self.lines.put(None)
				self.helper.join(2)
				raise ConnectionLost("The connection to the other system ended.")
			if line == mark or line.startswith(mark + " "):
				return line[len(mark):].strip()

	def alive(self):
		return self.process.poll() is None

	def close(self):
		try:
			self.process.stdin.close()
		except OSError:
			pass
		try:
			self.process.wait(3)
		except subprocess.TimeoutExpired:
			self.process.kill()


# ------------------------------------------------------------ the two kinds of system
class RemoteSystem(RealSystem):
	"""What RealSystem does, asked over a Channel. DNS and web questions about public names still go out from this computer."""

	def __init__(self, target, via, opener):
		self.target, self.via, self.opener = target, "%s to %s" % (via, target), opener
		self.channel = None
		self.connect()

	def connect(self):
		"""Open the connection, or open it again when it was lost."""
		if self.channel is None or not self.channel.alive():
			self.channel = self.opener()

	def close(self):
		if self.channel:
			self.channel.close()


class RemoteLinux(RemoteSystem):
	windows = False

	def ask(self, command, timeout=60):
		"""(exit code, output) of one shell command on the other system."""
		with self.channel.lock:
			self.channel.count += 1
			mark = "@@%d" % self.channel.count
			self.channel.send("o=$( { %s\n} </dev/null 2>&1 ); c=$?; printf '\\n%s %%s ' \"$c\"; printf '%%s' \"$o\" | base64 | tr -d '\\n'; echo" % (command, mark))
			code, _, text = self.channel.wait(mark, timeout + 20).partition(" ")
		return int(code), base64.b64decode(text)[:MAX_OUTPUT].decode("utf-8", "replace")

	def value(self, command):
		code, output = self.ask(command)
		return output.strip() if code == 0 else ""

	def run(self, *args, timeout=60):
		code, output = self.ask("timeout %d %s" % (timeout, " ".join(shlex.quote(arg) for arg in args)), timeout)
		if code in (126, 127):
			return None, "not found"
		if code == 124:
			crash_log.record("%s took longer than %d seconds on the other system" % (args[0], timeout))
			return None, "no answer within %d seconds" % timeout
		return code, output

	def hostname(self):
		return self.value("uname -n") or self.target

	def isAdmin(self):
		return self.value("id -u") == "0"

	@staticmethod
	def pattern(path):
		"""A path for the shell, with only * ? and [ ] left active."""
		return "".join(c if re.match(r"[\w/.*?\[\]!-]", c, re.ASCII) else "'\n'" if c == "\n" else "\\" + c for c in path)

	def exists(self, path):
		path = self.pattern(path)
		return self.value("for f in %s; do if [ -e \"$f\" ] || [ -L \"$f\" ]; then echo yes; break; fi; done" % path) == "yes" if path else False

	def readText(self, path):
		code, output = self.ask("head -c %d %s" % (MAX_READ, shlex.quote(path)))
		return output if code == 0 else None

	def newest(self, *patterns):
		times = [int(line) for line in self.value("stat -c %%Y %s 2>/dev/null || true" % " ".join(map(self.pattern, patterns))).split() if line.isdigit()]
		return datetime.fromtimestamp(max(times), timezone.utc) if times else None

	def programs(self):
		return []

	def registry(self, key, name=None):
		return None

	def localAddress(self):
		found = re.search(r"\bsrc (\d+\.\d+\.\d+\.\d+)", self.value("ip -4 route get 192.0.2.1"))
		return found.group(1) if found else None

	def portOpen(self, port):
		"""Read from the kernel's own list, because not every system has a tool to try a port with."""
		code, output = self.ask("cat /proc/net/tcp; cat /proc/net/tcp6 2>/dev/null || true")
		if code != 0 or "local_address" not in output:
			raise OSError("the list of open ports cannot be read")
		local = {"00000000", "0100007F", "0" * 32, "0000000000000000FFFF00000100007F"}
		for line in output.splitlines():
			parts = line.split()
			if len(parts) > 3 and parts[3] == "0A":
				address, _, number = parts[1].rpartition(":")
				if address in local and int(number, 16) == port:
					return True
		return False

	def tunnelReady(self, port):
		page = "http://127.0.0.1:%d/ready" % port
		text = self.value("curl -s -m 2 --noproxy '*' %s || wget -q -T 2 -t 1 --no-proxy -O - %s" % (page, page))
		try:
			answer = json.loads(text)
		except ValueError:
			return None
		return answer if isinstance(answer, dict) else None


def quoted(text):
	return "'" + text.replace("'", "''").replace("\u2019", "\u2019\u2019") + "'"


PROGRAMS = r"""
$places = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall')
$places += @(Get-ChildItem Registry::HKEY_USERS -ErrorAction SilentlyContinue | ForEach-Object { "Registry::$($_.Name)\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" })
$list = @(foreach ($place in $places) {
	if (Test-Path -LiteralPath $place -ErrorAction SilentlyContinue) {
		foreach ($key in Get-ChildItem -LiteralPath $place -ErrorAction SilentlyContinue) {
			if ($key.GetValue('DisplayName') -and -not $key.GetValue('ParentKeyName')) {
				@{ name = "$($key.GetValue('DisplayName'))"; version = "$($key.GetValue('DisplayVersion'))"; publisher = "$($key.GetValue('Publisher'))"; hidden = [bool]$key.GetValue('SystemComponent') }
			}
		}
	}
})
@{ list = $list }
"""


class RemoteWindows(RemoteSystem):
	windows = True

	def __init__(self, target, via, opener, wrap="& %s"):
		"""`wrap` is the command that runs a script block on the other system. When the shell is already there, & runs it on the spot."""
		self.wrap = wrap
		super().__init__(target, via, opener)

	def ask(self, script, timeout=60):
		"""What a PowerShell script on the other system returns. Raises OSError with its message when it fails."""
		# the answer is packed on the other side, so nothing on the way can change it
		whole = "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'\ntry { $v = & {\n%s\n}; $a = @{ ok = $true; value = $v } } catch { $a = @{ ok = $false; value = \"$_\" } }\n[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -Compress -Depth 6 -InputObject $a)))" % script
		packed = base64.b64encode(whole.encode("utf-8")).decode("ascii")
		block = "([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('%s'))))" % packed
		with self.channel.lock:
			self.channel.count += 1
			mark = "@@%d" % self.channel.count
			self.channel.send("$r = $null; try { $r = %s } catch { $r = '!' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(\"$_\")) }; \"%s $r\"" % (self.wrap % block, mark))
			text = self.channel.wait(mark, timeout + 20)
		if text.startswith("!") or not text:
			raise ConnectionLost("The other system did not take the question: %s" % (base64.b64decode(text[1:]).decode("utf-8", "replace")[:300] or "no answer"))
		answer = json.loads(base64.b64decode(text.split()[-1]).decode("utf-8", "replace"))
		if not answer["ok"]:
			raise OSError(str(answer["value"])[:2000])
		return answer["value"]

	def value(self, script, otherwise=None, timeout=60):
		try:
			return self.ask(script, timeout)
		except OSError as error:
			crash_log.record("The other system could not answer a question", error)
			return otherwise

	def run(self, *args, timeout=60):
		try:
			if args[0] == "powershell":
				# a remote session has no console to set
				script = "\n".join(line for line in args[-1].splitlines() if "[Console]::" not in line)
				return 0, str(self.ask("(& {\n%s\n} | Out-String)" % script, timeout))
			script = "$ErrorActionPreference = 'Continue'; $t = & \"$env:SystemRoot\\System32\\%s.exe\" %s 2>&1 | Out-String; @{ code = $LASTEXITCODE; text = $t }"
			answer = self.ask(script % (args[0], " ".join(quoted(arg) for arg in args[1:])), timeout)
			return answer["code"], answer["text"]
		except OSError as error:
			crash_log.record("%s failed on the other system" % args[0], error)
			return 1 if args[0] == "powershell" else None, str(error)

	def hostname(self):
		return self.value("[Net.Dns]::GetHostName()") or self.target

	def isAdmin(self):
		return bool(self.value("([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)", False))

	def exists(self, path):
		return bool(self.ask("Test-Path -Path ([Environment]::ExpandEnvironmentVariables(%s))" % quoted(path)))

	def readText(self, path):
		return None

	def newest(self, *patterns):
		return None

	def registry(self, key, name=None):
		answer = self.value("$b = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64'); $k = $b.OpenSubKey(%s); if ($null -eq $k) { $null } else { %s }" % (quoted(key), "$true" if name is None else "$k.GetValue(%s)" % quoted(name)))
		return answer["value"] if isinstance(answer, dict) and "value" in answer else answer

	def programs(self):
		found = {}
		rows = self.ask(PROGRAMS, 180)["list"] or []
		for row in [rows] if isinstance(rows, dict) else rows:
			item = {"name": str(row["name"]).strip()[:200], "version": str(row["version"] or "").strip()[:60], "publisher": str(row["publisher"] or "").strip()[:200], "hidden": bool(row["hidden"])}
			found[(item["name"], item["version"])] = item
		return sorted(found.values(), key=lambda item: item["name"].lower())

	def localAddress(self):
		return self.value("$u = New-Object Net.Sockets.UdpClient; try { $u.Connect('192.0.2.1', 9); $u.Client.LocalEndPoint.Address.ToString() } finally { $u.Close() }")

	def portOpen(self, port):
		return bool(self.ask("$c = New-Object Net.Sockets.TcpClient; try { $c.ConnectAsync('127.0.0.1', %d).Wait(2000) -and $c.Connected } catch { $false } finally { $c.Close() }" % port))

	def tunnelReady(self, port):
		text = self.value("$w = New-Object Net.WebClient; $w.Proxy = $null; try { $w.DownloadString('http://127.0.0.1:%d/ready') } catch { $e = $_.Exception; while ($e.InnerException -and -not $e.Response) { $e = $e.InnerException }; if ($e.Response) { (New-Object IO.StreamReader($e.Response.GetResponseStream())).ReadToEnd() } else { '' } }" % port)
		try:
			answer = json.loads(text or "")
		except (ValueError, TypeError):
			return None
		return answer if isinstance(answer, dict) else None


# ------------------------------------------------------------ finding out how to reach it
def answers(host, port, timeout=4):
	try:
		socket.create_connection((host, port), timeout=timeout).close()
		return True
	except (OSError, UnicodeError):
		return False


def banner(host, port, timeout=6):
	"""The first line an SSH server sends, "" when it sends none, None when nothing answers."""
	try:
		with socket.create_connection((host, port), timeout=timeout) as link:
			link.settimeout(timeout)
			try:
				return link.recv(255).decode("ascii", "replace")
			except OSError:
				return ""
	except (OSError, UnicodeError):
		return None


def sshProgram():
	if os.name == "nt":
		path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "OpenSSH" / "ssh.exe"
		return str(path) if path.is_file() else shutil.which("ssh")
	return shutil.which("ssh", path=REMOTE_PATH)


def sshSettings(program, host, port, user):
	"""What the person's own ssh settings say about this host: its real address, its port, and whether it is reached through another one."""
	args = [program, "-G"] + (["-p", str(port)] if port else []) + (["-l", user] if user else []) + ["--", host]
	try:
		done = subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
	except (OSError, subprocess.TimeoutExpired) as error:
		crash_log.record("The ssh settings could not be read", error)
		return {}
	return dict(line.split(" ", 1) for line in done.stdout.decode("utf-8", "replace").splitlines() if " " in line)


OLD_CRYPTO = {"key exchange method": "KexAlgorithms", "host key type": "HostKeyAlgorithms", "cipher": "Ciphers", "MAC": "MACs"}


def sshTrouble(errors, host):
	text = "\n".join(errors)
	if "IDENTIFICATION HAS CHANGED" in text:
		return "%s does not show the same identity key as last time. It may have been rebuilt, or somebody may be in between. Do not sign in. Confirm with the system's administrator. If it was rebuilt, remove the old key with: ssh-keygen -R %s" % (host, host)
	if "Host key verification failed" in text:
		return "The identity key of %s was not accepted. Connect once with ssh from a terminal, verify the key with the system's administrator, then try again." % host
	old = re.search(r"no matching (key exchange method|host key type|cipher|MAC) found\. Their offer: ([\w@.,+-]+)", text)
	if old:
		name, first = OLD_CRYPTO[old.group(1)], old.group(2).split(",")[0]
		return "%s only offers old encryption (%s) that ssh on this computer no longer uses. Preferred fix: update the software or SSH settings on the device. Until then, add this to your ssh config file for this one device:\n\nHost %s\n    %s +%s" % (host, old.group(2)[:200], host, name, first)
	if "Permission denied" in text or "Too many authentication failures" in text:
		return "%s did not accept the sign-in. Check the user name, and the password or key." % host
	if "timed out" in text or "refused" in text or "No route" in text:
		return "%s does not answer over SSH. Check the name, that it is on, and that a firewall does not block it." % host
	return "The SSH connection to %s did not work: %s" % (host, next((line for line in reversed(errors) if line.strip()), "no reason given"))


ASK = "#!/bin/sh\nexec \"$READINESS_PYTHON\" -E -s -B \"$READINESS_ASKPASS\" \"$@\"\n"


def sshChannel(program, host, port, user, command, ready, window, kind=Channel):
	"""A signed-in channel. `ready` is what proves that the other side works, see begin() of the channel. No command means the screen a person gets."""
	base = [program, "-T" if command else "-tt", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=4", "-o", "ClearAllForwardings=yes"]
	place = (["-p", str(port)] if port else []) + (["-l", user] if user else []) + ["--", host] + ([command] if command else [])

	def attempt(extra, timeout, **options):
		channel = kind(base + extra + place, echo=not window, **options)
		try:
			channel.begin(ready, timeout)
			return channel, []
		except ConnectionLost as error:
			channel.close()
			channel.helper.join(2)
			return None, channel.errors or [str(error)]

	if not window:
		# ssh asks in this same terminal
		channel, errors = attempt([], SIGN_IN)
	else:
		# a key or a signed-in agent needs no questions
		quiet = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
		channel, errors = attempt(["-o", "BatchMode=yes"], 40, **quiet)
		if channel is None and re.search("Permission denied|Host key verification failed|Too many auth", "\n".join(errors)) and "IDENTIFICATION HAS CHANGED" not in "\n".join(errors):
			if os.name == "nt":
				# ssh asks in a console window of its own
				start = subprocess.STARTUPINFO()
				channel, errors = attempt([], SIGN_IN, creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=start)
			else:
				with tempfile.TemporaryDirectory(prefix="readiness-") as folder:
					helper = Path(folder) / "ask"
					helper.write_text(ASK, encoding="ascii")
					helper.chmod(0o700)
					asking = dict(os.environ, SSH_ASKPASS=str(helper), SSH_ASKPASS_REQUIRE="force", READINESS_PYTHON=sys.executable, READINESS_ASKPASS=str(Path(__file__).with_name("askpass.py")))
					channel, errors = attempt([], SIGN_IN, env=asking, start_new_session=True)
	if channel is None:
		crash_log.record("The SSH connection did not work: %s" % " / ".join(errors[-5:]))
		raise ConnectError(sshTrouble(errors, host))
	return channel


LINUX_READY = "unset HISTFILE; LC_ALL=C; LANG=C; PATH=%s; export LC_ALL LANG PATH; command -v timeout >/dev/null && command -v base64 >/dev/null && printf '\\n@@ready\\n' || printf '\\n@@missing\\n'" % REMOTE_PATH
POWERSHELL = "powershell -NoProfile -NonInteractive -Command -"

OPEN_SESSION = (
	"$ErrorActionPreference = 'Stop'; try { $o = @{ ComputerName = $env:READINESS_HOST }; if ($env:READINESS_SSL) { $o.UseSSL = $true }; "
	"if ($env:READINESS_USER) { $c = Get-Credential -UserName $env:READINESS_USER -Message ('Sign in to ' + $env:READINESS_HOST); if (-not $c) { throw 'The sign-in was cancelled.' }; $o.Credential = $c }; "
	"$s = New-PSSession @o; '@@open yes' } catch { '@@open !' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(\"$_\")) }")


def powershellProgram():
	return str(Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe")


def isAddress(host):
	return ":" in host or re.fullmatch(r"\d+\.\d+\.\d+\.\d+", host) is not None


def nameFor(address):
	"""The name behind an address, when the name leads back to it. Windows only trusts its own sign-in when it is given a name."""
	try:
		name = socket.gethostbyaddr(address)[0]
		return name if HOST.fullmatch(name) and address in {item[4][0] for item in socket.getaddrinfo(name, None)} else address
	except (OSError, UnicodeError):
		return address


def sessionChannel(host, user, ssl, window):
	name = nameFor(host) if isAddress(host) else host
	env = system_access.plainEnvironment(READINESS_HOST=name, READINESS_USER=user, READINESS_SSL="1" if ssl else "")
	channel = Channel([powershellProgram(), "-NoLogo", "-NoProfile", "-Command", "-"], env=env, creationflags=subprocess.CREATE_NO_WINDOW if window else 0)
	channel.send(OPEN_SESSION)
	try:
		answer = channel.wait("@@open", SIGN_IN)
	except ConnectionLost as error:
		raise ConnectError("PowerShell on this computer could not open the connection: %s" % (" ".join(channel.errors[-3:])[:300] or error)) from error
	if answer != "yes":
		channel.close()
		why = base64.b64decode(answer[1:]).decode("utf-8", "replace")
		crash_log.record("The PowerShell remoting connection did not work: %s" % why)
		advice = "Use an account that is an admin on %s, or a member of its Remote Management Users group." % name
		if isAddress(name):
			advice = "Try its host name instead of the IP address. Windows accepts an address only over HTTPS, or when it is on this computer's TrustedHosts list."
		raise ConnectError("%s did not accept the connection. %s\n\nWindows says: %s" % (name, advice, " ".join(why.split())[:400]))
	return channel


def open(target, user="", window=False):
	"""A connected system. Finds out by itself whether to use SSH or PowerShell remoting."""
	host, port, inside = splitTarget(target)
	user = checkUser(user) or inside
	program = sshProgram()
	own = sshSettings(program, host, port, user) if program else {}
	real, number = own.get("hostname", host), int(own.get("port", port or 22))
	throughOther = own.get("proxyjump", "none") != "none" or own.get("proxycommand", "none") != "none"
	# an explicit port always means SSH
	if os.name == "nt" and not port and not throughOther:
		for sessionPort, ssl in ((5985, False), (5986, True)):
			if answers(host, sessionPort):
				return RemoteWindows(host, "PowerShell remoting", lambda: sessionChannel(host, user, ssl, window), "Invoke-Command -Session $s -ScriptBlock %s")
	hello = "" if throughOther else banner(real, number)
	if hello is None:
		both = os.name == "nt" and not port
		raise ConnectError("%s does not answer%s. Check the name or address, that the system is on, and that its firewall permits the connection.\n\nA Linux system needs its SSH server running. A Windows system needs %s." % (
			host, " on port %d (SSH)%s" % (number, ", 5985 or 5986 (PowerShell remoting)" if both else ""), "PowerShell remoting turned on" if both else "its OpenSSH server running, or run this tool from a Windows computer, which can use PowerShell remoting"))
	if program is None:
		raise ConnectError("This computer has no ssh program. On Windows it is an optional feature called OpenSSH Client. You can also copy this tool to %s and run it there." % host)
	if "windows" in hello.lower():
		return RemoteWindows(host, "SSH", lambda: sshChannel(program, host, port, user, POWERSHELL, "'@@ready'", window))
	return RemoteLinux(host, "SSH", lambda: sshChannel(program, host, port, user, "sh", LINUX_READY, window))
