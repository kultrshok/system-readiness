#!/usr/bin/env python3
# history: keeps every run, with its certificate, as one base64 string per file.
"""A record is base64 text of gzipped JSON: {"format": 1, "result": <the run>, "certificate": <base64 PDF or null>}.
Base64 only packs the data. It is not encryption, and it does not prove that nobody changed the file.
"""

import base64
import binascii
import json
import re
import zlib
from datetime import datetime
from pathlib import Path

import certificate
import crash_log
import cve_feed
import fixes
import gates

FORMAT = 1
MAX_STRING = 20_000_000
MAX_UNPACKED = 60_000_000
MAX_LISTED = 1000
STATES = (gates.PASS, gates.WARNING, gates.RED, gates.NA)


class RecordError(Exception):
	"""A string that is not a usable record, worded for the person."""


def encode(result):
	"""One run as a base64 string, with the certificate inside when the system passed."""
	pdf = base64.b64encode(certificate.build(result)).decode("ascii") if result["passed"] else None
	body = json.dumps({"format": FORMAT, "result": result, "certificate": pdf}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
	packer = zlib.compressobj(9, zlib.DEFLATED, 31)
	return base64.b64encode(packer.compress(body) + packer.flush()).decode("ascii")


def text(value, limit=5000):
	if not isinstance(value, str) or len(value) > limit:
		raise ValueError("text")
	return value


def texts(value, limit=20000):
	if not isinstance(value, list) or len(value) > limit:
		raise ValueError("list")
	return [text(item) for item in value]


def cleanFinding(raw):
	if raw["severity"] not in gates.RANK:
		raise ValueError("severity")
	links = [(text(link[0]), text(link[1])) for link in raw["links"]]
	return {"severity": raw["severity"], "text": text(raw["text"]), "items": texts(raw["items"]), "fix": texts(raw["fix"]), "links": fixes.cleanLinks(links)}


def cleanResult(raw):
	"""Only the known fields, with the types the rest of the tool counts on."""
	found = []
	for gate in raw["gates"][:gates.MAX_GATES]:
		if gate["status"] not in STATES or gate["severity"] not in (gates.RED, gates.WARNING):
			raise ValueError("status")
		found.append({
			"id": text(gate["id"]), "name": text(gate["name"]), "severity": gate["severity"], "status": gate["status"], "why": text(gate["why"]),
			"summary": text(gate["summary"], 100_000), "findings": [cleanFinding(item) for item in gate["findings"]],
		})
	when = text(raw["time"])
	if datetime.fromisoformat(when).tzinfo is None:
		raise ValueError("time")
	checked = [gate for gate in found if gate["status"] != gates.NA]
	return {
		"system": text(raw["system"]), "os": text(raw["os"]), "role": text(raw.get("role", "")), "simulated": bool(raw["simulated"]), "via": text(raw.get("via", "")), "time": when, "gates": found, "off": texts(raw["off"]),
		"passed": bool(checked) and all(gate["status"] != gates.RED for gate in checked),
	}


def decode(string):
	"""(result, certificate PDF or None) from a record string."""
	string = "".join(string.split())
	if not string or len(string) > MAX_STRING:
		raise RecordError("That is not a saved check: it is %s." % ("empty" if not string else "far too long"))
	try:
		unpacker = zlib.decompressobj(31)
		body = unpacker.decompress(base64.b64decode(string, validate=True), MAX_UNPACKED)
		if not unpacker.eof:
			raise ValueError("cut off or too large")
		raw = json.loads(body)
		if raw["format"] != FORMAT:
			raise RecordError("That check was saved by another version of this tool.")
		result = cleanResult(raw["result"])
		pdf = base64.b64decode(raw["certificate"], validate=True) if raw["certificate"] else None
	except (ValueError, KeyError, TypeError, IndexError, RecursionError, AttributeError, binascii.Error, zlib.error) as error:
		raise RecordError("That is not a complete saved check. Copy the whole string and try again.") from error
	if pdf is not None and (not result["passed"] or not pdf.startswith(b"%PDF-")):
		raise RecordError("The certificate in that saved check does not fit its result, so it was not opened.")
	return result, pdf


def folders():
	"""Beside the tool first, so a shared folder or USB stick collects every machine. The user's own folder when that is read-only."""
	return gates.HOME / "history", gates.userFolder() / "history"


def writable():
	"""The first history folder that takes files."""
	for folder in folders():
		try:
			folder.mkdir(parents=True, exist_ok=True)
			probe = folder / (".write-test-%s" % cve_feed.unique())
			probe.write_text("", encoding="ascii")
			probe.unlink()
			return folder
		except OSError:
			continue
	return folders()[1]


def save(result):
	string = encode(result)
	name = "%s%s-%s" % ("SIMULATED-" if result["simulated"] else "", re.sub(r"[^A-Za-z0-9._-]+", "-", result["system"]).strip("-.")[:80] or "system", datetime.fromisoformat(result["time"]).strftime("%Y%m%d-%H%M%S"))
	for number, folder in enumerate(folders()):
		try:
			folder.mkdir(parents=True, exist_ok=True)
			for extra in [""] + ["-%d" % n for n in range(2, 100)]:
				try:
					with open(folder / (name + extra + ".txt"), "x", encoding="ascii") as out:
						out.write(string + "\n")
					return folder / (name + extra + ".txt")
				except FileExistsError:
					continue
			raise FileExistsError(name)
		except OSError as error:
			if number == 1:
				raise
			crash_log.record("The history beside the tool cannot be written, so the user's folder is used", error)


def read(path):
	path = Path(path)
	try:
		if path.stat().st_size > MAX_STRING:
			raise RecordError("%s is too large to be a saved check." % path.name)
		return path.read_text(encoding="ascii")
	except (OSError, UnicodeDecodeError) as error:
		raise RecordError("%s cannot be read (%s)." % (path.name, type(error).__name__)) from error


def listAll(folder=None):
	"""[(path, result, certificate or None)], newest first. Files that cannot be read are logged and left out."""
	files = list(Path(folder).glob("*.txt")) if folder else [path for place in folders() if place.is_dir() for path in place.glob("*.txt")]
	found = []
	for path in sorted(files, key=lambda path: path.stat().st_mtime, reverse=True)[:MAX_LISTED]:
		try:
			found.append((path, *decode(read(path))))
		except RecordError as error:
			crash_log.record("A saved check could not be opened: %s" % path.name, error)
	return sorted(found, key=lambda row: datetime.fromisoformat(row[1]["time"]), reverse=True)
