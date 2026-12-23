#!/usr/bin/env python3
# device_api: talks to the HTTPS APIs of network devices. Every request here only reads.
"""Devices mostly come with a certificate they signed themselves. Turning the check off would let anyone in between read the password,
so the tool shows the certificate's fingerprint and only goes on once a person has confirmed that one certificate.
"""

import base64
import hashlib
import http.client
import json
import re
import socket
import ssl
import urllib.error
import urllib.request
from urllib.parse import quote, urlencode
from xml.sax.saxutils import escape

import crash_log
import cve_feed
from common import CantTell
from remote import ConnectError
from system_access import ConnectionLost, NoRedirect

MAX_ANSWER = 40_000_000
MERAKI = "https://api.meraki.com/api/v1/"
AGENT = {"User-Agent": "system-readiness-check"}


class UnknownCertificate(ConnectError):
	"""The device's certificate is not signed by anyone this computer trusts. `fingerprint` is what a person has to compare."""

	def __init__(self, host, fingerprint):
		super().__init__("%s shows a certificate that this computer does not know. Its SHA-256 fingerprint is\n\n%s\n\nCompare it with the certificate on the device itself. If it is the same, add it for this device: fingerprint = %s in devices.ini, or --fingerprint. If it is not, stop: the connection may be intercepted." % (host, fingerprint, fingerprint))
		self.fingerprint = fingerprint


def plainFingerprint(text):
	text = re.sub(r"[^0-9a-f]", "", text.lower())
	if len(text) != 64:
		raise ConnectError("A fingerprint is SHA-256: 64 digits and letters from a to f. Colons are fine.")
	return text


class Https:
	"""One HTTPS address. Nothing is sent before the certificate is accepted, redirects are not followed and no proxy is used."""

	def __init__(self, host, port=443, fingerprint="", ca=""):
		self.host, self.port, self.fingerprint = host, port, plainFingerprint(fingerprint) if fingerprint else ""
		try:
			self.context = ssl.create_default_context(cafile=ca) if ca else cve_feed.tlsContext()
		except (OSError, ssl.SSLError) as error:
			raise ConnectError("The certificate file %s cannot be used (%s)." % (ca, error)) from error
		self.loose = ssl.create_default_context()
		self.loose.check_hostname, self.loose.verify_mode = False, ssl.CERT_NONE

	def shown(self):
		"""The fingerprint of the certificate the device shows."""
		with socket.create_connection((self.host, self.port), timeout=20) as raw, self.loose.wrap_socket(raw, server_hostname=self.host) as link:
			return hashlib.sha256(link.getpeercert(True)).hexdigest()

	def ask(self, method, path, body=None, headers=None, timeout=60):
		"""(status, answer as bytes)."""
		link = http.client.HTTPSConnection(self.host, self.port, timeout=timeout, context=self.loose if self.fingerprint else self.context)
		try:
			link.connect()
			if self.fingerprint:
				found = hashlib.sha256(link.sock.getpeercert(True)).hexdigest()
				if found != self.fingerprint:
					raise ConnectError("%s shows another certificate than the one you confirmed. Its fingerprint is now %s. It may have been renewed, or the connection may be intercepted. Confirm with the device administrator before continuing." % (self.host, found))
			link.request(method, path, body, dict(AGENT, Connection="close", **(headers or {})))
			reply = link.getresponse()
			data = reply.read(MAX_ANSWER + 1)
			if len(data) > MAX_ANSWER:
				raise ConnectionLost("%s sent more than fits." % self.host)
			return reply.status, data
		except ssl.SSLCertVerificationError as error:
			raise UnknownCertificate(self.host, self.shown()) from error
		except ssl.SSLError as error:
			raise ConnectError("%s and this computer do not agree on encryption (%s). Its software is probably too old." % (self.host, error.reason)) from error
		except (OSError, http.client.HTTPException) as error:
			raise ConnectError("%s does not answer on port %d (%s). Check the address, that its API is turned on, and that a firewall lets you in." % (self.host, self.port, error)) from error
		finally:
			link.close()


def judged(host, status, data):
	"""The answer, or why there is none. The answer itself never goes to the log: it can hold passwords."""
	if status in (401, 403):
		raise ConnectError("%s did not accept the sign-in (HTTP %d). Check the user name, password or key, and that the account may use the API from this address." % (host, status))
	if status in (404, 405, 501):
		raise CantTell("%s does not have this part of the API (HTTP %d)." % (host, status))
	if status != 200:
		raise CantTell("%s answered with HTTP %d." % (host, status))
	return data


def fromJson(data):
	try:
		return json.loads(data)
	except ValueError as error:
		raise CantTell("The device's answer is not valid JSON.") from error


def basic(user, secret):
	return {"Authorization": "Basic " + base64.b64encode(("%s:%s" % (user, secret)).encode("utf-8")).decode("ascii")}


# ------------------------------------------------------------ APIs that take the same commands as the command line
def eapi(link, user, secret):
	def run(command, timeout):
		body = {"jsonrpc": "2.0", "method": "runCmds", "id": "readiness", "params": {"version": 1, "format": "text", "cmds": ["enable", command]}}
		answer = fromJson(judged(link.host, *link.ask("POST", "/command-api", json.dumps(body), dict(basic(user, secret), **{"Content-Type": "application/json"}), timeout)))
		if "error" in answer:
			raise CantTell("The device did not accept \"%s\". The account may not be allowed to, or this model does not have it." % command)
		return str(answer["result"][-1]["output"])
	return run


def nxapi(link, user, secret):
	def run(command, timeout):
		body = {"ins_api": {"version": "1.0", "type": "cli_show_ascii", "chunk": "0", "sid": "1", "input": command, "output_format": "json"}}
		answer = fromJson(judged(link.host, *link.ask("POST", "/ins", json.dumps(body), dict(basic(user, secret), **{"Content-Type": "application/json"}), timeout)))
		found = answer["ins_api"]["outputs"]["output"]
		if str(found.get("code")) != "200":
			raise CantTell("The device did not accept \"%s\". The account may not be allowed to, or this model does not have it." % command)
		return str(found.get("body") or "")
	return run


# the words of an operational command that are values, not elements
VALUES = {"show interface all": "<show><interface>all</interface></show>"}


def panCommand(command):
	"""show system info as <show><system><info></info></system></show>."""
	if command in VALUES:
		return VALUES[command]
	names = [escape(word) for word in command.split()]
	return "".join("<%s>" % name for name in names) + "".join("</%s>" % name for name in reversed(names))


def panos(link, user, secret):
	def ask(fields, headers, timeout=60):
		return judged(link.host, *link.ask("POST", "/api/", urlencode(fields), dict(headers, **{"Content-Type": "application/x-www-form-urlencoded"}), timeout)).decode("utf-8", "replace")
	key = secret
	if user:
		found = re.search(r"<key>([^<]+)</key>", ask({"type": "keygen", "user": user, "password": secret}, {}))
		if not found:
			raise ConnectError("%s did not accept the user name or password." % link.host)
		key = found.group(1)
	return lambda command, timeout: ask({"type": "op", "cmd": panCommand(command)}, {"X-PAN-KEY": key}, timeout)


# ------------------------------------------------------------ APIs with their own answers. Each gives ask(path)
def remembered(ask):
	known = {}

	def once(path, body=None):
		mark = path, json.dumps(body)
		if mark not in known:
			known[mark] = ask(path, body)
		return known[mark]
	return once


def fortios(link, user, secret):
	return remembered(lambda path, body: fromJson(judged(link.host, *link.ask("GET", "/api/v2/" + path, None, {"Authorization": "Bearer " + secret}))))


def f5(link, user, secret):
	kind = {"Content-Type": "application/json"}
	found = fromJson(judged(link.host, *link.ask("POST", "/mgmt/shared/authn/login", json.dumps({"username": user, "password": secret, "loginProviderName": "tmos"}), kind)))
	try:
		token = {"X-F5-Auth-Token": found["token"]["token"]}
	except (KeyError, TypeError):
		raise ConnectError("%s did not give a sign-in token." % link.host) from None

	def ask(path, body):
		if body is not None:
			return fromJson(judged(link.host, *link.ask("POST", "/mgmt/tm/" + path, json.dumps(body), dict(kind, **token))))
		return fromJson(judged(link.host, *link.ask("GET", "/mgmt/tm/" + path, None, token)))
	return remembered(ask)


def webAnswer(request, limit=MAX_ANSWER):
	"""(status, body) of a request to a public service, through the proxy this computer uses."""
	opener = urllib.request.build_opener(NoRedirect(), urllib.request.HTTPSHandler(context=cve_feed.tlsContext()))
	try:
		with opener.open(request, timeout=60) as reply:
			data = reply.read(limit + 1)
			if len(data) > limit:
				raise ConnectionLost("The service sent more than fits.")
			return reply.status, data
	except urllib.error.HTTPError as error:
		return error.code, error.read(limit)
	except (OSError, ValueError, http.client.HTTPException) as error:
		crash_log.record("A web service could not be reached", error)
		raise ConnectError("%s cannot be reached (%s). Check the connection and the proxy." % (request.host, getattr(error, "reason", error))) from error


def meraki(serial, user, secret):
	def ask(path, body):
		address = MERAKI + path.replace("{serial}", quote(serial, safe=""))
		status, data = webAnswer(urllib.request.Request(address, headers=dict(AGENT, Authorization="Bearer " + secret)))
		if status in (301, 302, 307, 308):
			raise CantTell("The Meraki dashboard sent the question to another address.")
		return fromJson(judged("The Meraki dashboard", status, data))
	return remembered(ask)
