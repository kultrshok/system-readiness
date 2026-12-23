#!/usr/bin/env python3
# snmp: a small read-only SNMP client, versions 2c and 3. It can ask for values and has no way to set one.
"""Version 3 signs with SHA-1 or SHA-2 (RFC 3414, RFC 7860) and encrypts with AES-128 (RFC 3826).
Python's standard library has no AES, so the few lines that encrypt one block are here. The tests hold them against the published examples.
"""

import hashlib
import hmac
import os
import re
import secrets
import socket
import time

INTEGER, OCTETS, NULL, OID, SEQUENCE = 0x02, 0x04, 0x05, 0x06, 0x30
IPADDRESS, COUNTER, GAUGE, TICKS, COUNTER64 = 0x40, 0x41, 0x42, 0x43, 0x46
GET, RESPONSE, BULK, REPORT = 0xA0, 0xA2, 0xA5, 0xA8
MISSING = {0x80, 0x81, 0x82}
MAX_ROWS = 20_000
MAX_DATAGRAM = 65_535
# hash name, length of the signature that is sent
SIGNING = {"sha1": ("sha1", 12), "sha224": ("sha224", 16), "sha256": ("sha256", 24), "sha384": ("sha384", 32), "sha512": ("sha512", 48)}
NOT_IN_TIME = "1.3.6.1.6.3.15.1.1.2.0"
REPORTS = {
	"1.3.6.1.6.3.15.1.1.1.0": "it does not support this security level",
	NOT_IN_TIME: "its clock counter does not match",
	"1.3.6.1.6.3.15.1.1.3.0": "it does not know this user name",
	"1.3.6.1.6.3.15.1.1.4.0": "it does not recognize its own engine ID",
	"1.3.6.1.6.3.15.1.1.5.0": "the authentication password or method is wrong",
	"1.3.6.1.6.3.15.1.1.6.0": "the privacy password or method is wrong",
}


class SnmpError(Exception):
	"""Why the device did not answer over SNMP, worded for the person."""


# ------------------------------------------------------------ BER, the way SNMP packs its values
def pack(tag, body):
	size = len(body)
	if size < 128:
		return bytes([tag, size]) + body
	length = size.to_bytes((size.bit_length() + 7) // 8, "big")
	return bytes([tag, 128 | len(length)]) + length + body


def packInteger(value, tag=INTEGER):
	return pack(tag, value.to_bytes(value.bit_length() // 8 + 1, "big", signed=True))


def packOid(text):
	parts = [int(part) for part in text.strip(".").split(".")]
	out = bytearray()
	for number in [parts[0] * 40 + parts[1]] + parts[2:]:
		chunk = [number & 127]
		while number := number >> 7:
			chunk.append(128 | number & 127)
		out += bytes(reversed(chunk))
	return pack(OID, bytes(out))


def unpack(data, start=0):
	"""(tag, body, position after it)."""
	try:
		tag, size, at = data[start], data[start + 1], start + 2
		if size & 128:
			count = size & 127
			if not 0 < count <= 4:
				raise SnmpError("The answer is not valid SNMP.")
			size, at = int.from_bytes(data[at:at + count], "big"), at + count
		if at + size > len(data):
			raise SnmpError("The answer was cut off.")
		return tag, data[at:at + size], at + size
	except IndexError:
		raise SnmpError("The answer was cut off.") from None


def unpackAll(body):
	at, found = 0, []
	while at < len(body):
		tag, value, at = unpack(body, at)
		found.append((tag, value))
	return found


def oidText(body):
	numbers, number = [], 0
	for byte in body:
		number = number << 7 | byte & 127
		if not byte & 128:
			numbers.append(number)
			number = 0
	if not numbers:
		return ""
	first = min(numbers[0] // 40, 2)
	return ".".join(map(str, [first, numbers[0] - first * 40] + numbers[1:]))


def value(tag, body):
	if tag == OCTETS:
		return body
	if tag == OID:
		return oidText(body)
	if tag == IPADDRESS:
		return ".".join(map(str, body))
	if tag == INTEGER:
		return int.from_bytes(body, "big", signed=True)
	if tag in (COUNTER, GAUGE, TICKS, COUNTER64):
		return int.from_bytes(body, "big")
	return None


def text(found):
	"""A value as text for people."""
	return found.decode("utf-8", "replace").strip("\0 \r\n") if isinstance(found, bytes) else "" if found is None else str(found)


# ------------------------------------------------------------ AES-128, encryption of one block
def table():
	box, p, q = [0] * 256, 1, 1
	while True:
		p = p ^ (p << 1) & 255 ^ (0x1B if p & 128 else 0)
		q ^= q << 1
		q ^= q << 2
		q ^= q << 4
		q &= 255
		if q & 128:
			q ^= 9
		turn = lambda n: (q << n | q >> 8 - n) & 255
		box[p] = q ^ turn(1) ^ turn(2) ^ turn(3) ^ turn(4) ^ 0x63
		if p == 1:
			break
	box[0] = 0x63
	return box


BOX = table()


def twice(value):
	return (value << 1 ^ (0x1B if value & 128 else 0)) & 255


def roundKeys(key):
	words, step = [list(key[i:i + 4]) for i in range(0, 16, 4)], 1
	for number in range(4, 44):
		word = list(words[-1])
		if number % 4 == 0:
			word = [BOX[byte] for byte in word[1:] + word[:1]]
			word[0] ^= step
			step = twice(step)
		words.append([a ^ b for a, b in zip(words[number - 4], word)])
	return [sum(words[i:i + 4], []) for i in range(0, 44, 4)]


def encryptBlock(keys, block):
	state = [a ^ b for a, b in zip(block, keys[0])]
	for number in range(1, 11):
		state = [BOX[state[(i + 4 * (i % 4)) % 16]] for i in range(16)]
		if number < 10:
			mixed = []
			for at in range(0, 16, 4):
				column = state[at:at + 4]
				every = column[0] ^ column[1] ^ column[2] ^ column[3]
				mixed += [column[i] ^ every ^ twice(column[i] ^ column[(i + 1) % 4]) for i in range(4)]
			state = mixed
		state = [a ^ b for a, b in zip(state, keys[number])]
	return bytes(state)


def aesCfb(key, start, data, decrypt=False):
	keys, out = roundKeys(key), bytearray()
	for at in range(0, len(data), 16):
		block = data[at:at + 16]
		done = bytes(a ^ b for a, b in zip(block, encryptBlock(keys, start)))
		out += done
		start = block if decrypt else done
	return bytes(out)


def localKey(name, password, engine):
	"""The key for one device: the password stretched to a megabyte, then tied to the device's engine ID."""
	raw = password.encode("utf-8")
	whole = hashlib.new(name, (raw * (1_048_576 // len(raw) + 1))[:1_048_576]).digest()
	return hashlib.new(name, whole + engine + whole).digest()


# ------------------------------------------------------------ the client
class Client:
	"""`login` is {"community": ...} for version 2c, or {"user", "auth", "authPassword", "privPassword"} for version 3."""

	def __init__(self, host, port, login, timeout=3, tries=3):
		self.host, self.login, self.timeout, self.tries = host, login, timeout, tries
		self.three = "user" in login
		self.engine, self.boots, self.clock, self.seen, self.number = b"", 0, 0, 0.0, secrets.randbelow(1 << 30)
		if self.three:
			for key in ("authPassword", "privPassword"):
				if login.get(key) and len(login[key]) < 8:
					raise SnmpError("SNMPv3 passwords have at least 8 characters.")
			if login.get("privPassword") and not login.get("authPassword"):
				raise SnmpError("SNMPv3 cannot encrypt without an authentication password.")
			self.hashName, self.signed = SIGNING[login.get("auth") or "sha256"]
		try:
			family, kind, _, _, address = socket.getaddrinfo(host, port, type=socket.SOCK_DGRAM)[0]
			self.link = socket.socket(family, kind)
			self.link.settimeout(timeout)
			# a connected socket only takes answers from this address
			self.link.connect(address)
		except (OSError, UnicodeError) as error:
			raise SnmpError("%s cannot be reached (%s)." % (host, error)) from error

	def close(self):
		self.link.close()

	def exchange(self, message, accept):
		for attempt in range(self.tries):
			try:
				self.link.send(message)
				end = time.monotonic() + self.timeout
				while (left := end - time.monotonic()) > 0:
					self.link.settimeout(left)
					found = accept(self.link.recv(MAX_DATAGRAM))
					if found is not None:
						return found
			except TimeoutError:
				continue
			except OSError as error:
				raise SnmpError("%s refused the SNMP question (%s)." % (self.host, error.strerror or type(error).__name__)) from error
		raise SnmpError("%s does not answer over SNMP. A wrong %s looks exactly the same as a blocked port." % (self.host, "user or password" if self.three else "community"))

	def ask(self, kind, oids, first=0, second=0):
		"""[(oid, tag, value)] for one request."""
		self.number = self.number % (1 << 30) + 1
		number = self.number
		rows = pack(SEQUENCE, b"".join(pack(SEQUENCE, packOid(oid) + pack(NULL, b"")) for oid in oids))
		pdu = pack(kind, packInteger(number) + packInteger(first) + packInteger(second) + rows)
		if self.three:
			if not self.engine:
				self.discover()
			tag, answer = self.secured(pdu, number)
			if tag == REPORT and self.reason(answer) == NOT_IN_TIME:
				# the first signed report carries the right time
				tag, answer = self.secured(pdu, number)
			if tag == REPORT:
				raise SnmpError("%s turned the SNMPv3 question down: %s." % (self.host, REPORTS.get(self.reason(answer), "no reason it named")))
		else:
			message = pack(SEQUENCE, packInteger(1) + pack(OCTETS, self.login["community"].encode("utf-8")) + pdu)

			def accept(data):
				try:
					tag, body = unpackAll(unpack(data)[1])[2]
					return (tag, body) if tag == RESPONSE and value(*unpackAll(body)[0]) == number else None
				except (SnmpError, IndexError):
					return None
			tag, answer = self.exchange(message, accept)
		return self.rows(answer)

	def rows(self, body):
		fields = unpackAll(body)
		if len(fields) != 4:
			raise SnmpError("The answer is not valid SNMP.")
		status = value(*fields[1])
		if status:
			raise SnmpError("%s answered with SNMP error %d." % (self.host, status))
		found = []
		for tag, row in unpackAll(fields[3][1]):
			name, item = unpackAll(row)
			found.append((oidText(name[1]), item[0], value(*item)))
		return found

	def reason(self, body):
		rows = unpackAll(unpackAll(body)[3][1])
		return oidText(unpackAll(rows[0][1])[0][1]) if rows else ""

	# ---- version 3
	def message(self, number, flags, pdu, user=b"", private=b"", signature=b""):
		scoped = pdu if private else pack(SEQUENCE, pack(OCTETS, self.engine) + pack(OCTETS, b"") + pdu)
		security = pack(SEQUENCE, pack(OCTETS, self.engine) + packInteger(self.boots) + packInteger(self.now()) + pack(OCTETS, user) + pack(OCTETS, signature) + pack(OCTETS, private))
		head = pack(SEQUENCE, packInteger(number) + packInteger(MAX_DATAGRAM) + pack(OCTETS, bytes([flags])) + packInteger(3))
		return pack(SEQUENCE, packInteger(3) + head + pack(OCTETS, security) + scoped)

	def now(self):
		return self.clock + int(time.monotonic() - self.seen) if self.seen else 0

	@staticmethod
	def split(data):
		"""(message id, flags, security fields, scoped part) of a version 3 message."""
		version, head, security, scoped = unpackAll(unpack(data)[1])
		names = unpackAll(head[1])
		return value(*names[0]), names[2][1][0], [value(*item) for item in unpackAll(unpack(security[1])[1])], scoped

	def discover(self):
		"""Ask for the device's engine ID, unsigned, as RFC 3414 describes."""
		self.number += 1
		number = self.number
		pdu = pack(GET, packInteger(number) + packInteger(0) + packInteger(0) + pack(SEQUENCE, b""))

		def accept(data):
			try:
				found, flags, security, scoped = self.split(data)
				return security if found == number and security[0] else None
			except (SnmpError, IndexError, ValueError):
				return None
		security = self.exchange(self.message(number, 4, pdu), accept)
		self.engine, self.boots, self.clock, self.seen = security[0], security[1], security[2], time.monotonic()
		password = self.login.get("authPassword")
		self.authKey = localKey(self.hashName, password, self.engine) if password else b""
		self.privKey = localKey(self.hashName, self.login["privPassword"], self.engine)[:16] if self.login.get("privPassword") else b""

	def secured(self, pdu, number):
		flags = 4 | (1 if self.authKey else 0) | (2 if self.privKey else 0)
		user, private, body = self.login["user"].encode("utf-8"), b"", pdu
		moment = self.now()
		if self.privKey:
			private = secrets.token_bytes(8)
			scoped = pack(SEQUENCE, pack(OCTETS, self.engine) + pack(OCTETS, b"") + pdu)
			body = pack(OCTETS, aesCfb(self.privKey, self.boots.to_bytes(4, "big") + moment.to_bytes(4, "big") + private, scoped))
		blank = b"\0" * self.signed if self.authKey else b""
		# the time in the message has to be the one the encryption used
		self.clock, self.seen = moment, time.monotonic()
		message = self.message(number, flags, body, user, private, blank)
		if self.authKey:
			signature = hmac.new(self.authKey, message, self.hashName).digest()[:self.signed]
			at = message.index(pack(OCTETS, user) + pack(OCTETS, blank)) + len(pack(OCTETS, user)) + 2
			message = message[:at] + signature + message[at + self.signed:]

		def accept(data):
			try:
				found, sent, security, scoped = self.split(data)
				if found != number or security[0] != self.engine:
					return None
				if self.authKey and sent & 1:
					mark = pack(OCTETS, security[4])
					at = data.index(pack(OCTETS, security[3]) + mark) + len(pack(OCTETS, security[3])) + 2
					plain = data[:at] + b"\0" * len(security[4]) + data[at + len(security[4]):]
					if not hmac.compare_digest(hmac.new(self.authKey, plain, self.hashName).digest()[:self.signed], security[4]):
						return None
					self.boots, self.clock, self.seen = security[1], security[2], time.monotonic()
				if self.privKey and sent & 2:
					clear = aesCfb(self.privKey, security[1].to_bytes(4, "big") + security[2].to_bytes(4, "big") + security[5], scoped[1], True)
					scoped = unpack(clear)[:2]
				tag, body = unpackAll(scoped[1])[2]
				# only a report may come back with less protection than the question had
				if tag != REPORT and sent & 3 != flags & 3:
					return None
				return (tag, body) if tag in (RESPONSE, REPORT) else None
			except (SnmpError, IndexError, ValueError, TypeError, OverflowError):
				return None
		return self.exchange(message, accept)

	# ---- what the rest of the tool uses
	def get(self, *oids):
		"""Values in order, None for what is not there."""
		return [None if tag in MISSING else found for _, tag, found in self.ask(GET, oids)]

	def walk(self, root):
		"""{rest of the oid: value} below a root."""
		root = root.strip(".")
		found, at = {}, root
		while len(found) < MAX_ROWS:
			rows = self.ask(BULK, [at], 0, 25)
			if not rows:
				break
			for oid, tag, item in rows:
				if tag in MISSING or not oid.startswith(root + ".") or oid[len(root) + 1:] in found:
					return found
				found[oid[len(root) + 1:]] = item
				at = oid
		return found


def isOid(text):
	return re.fullmatch(r"\.?[0-2](?:\.\d{1,10}){1,60}", text) is not None
