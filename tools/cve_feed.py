#!/usr/bin/env python3
# cve_feed: builds and reads the local CVE list (SQLite) that installed Windows software and network devices are compared with.
# Sources: NVD JSON 2.0 feeds and the CISA known-exploited list. Downloads happen only when asked for.
"""Command line: python cve_feed.py build <file.db>   (full build, or a quick update when the list is recent)"""

import gzip
import hashlib
import io
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import sys
import time
import urllib.request
from urllib.parse import quote
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import platforms

NVD = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-%s"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_YEAR = 2002
# the NVD "modified" feed covers the last 8 days; one day is kept as a margin
QUICK_DAYS = 7
MAX_DOWNLOAD = 400_000_000
MAX_LIST = 1_500_000_000
CHUNK = 1 << 20
SCHEMA_VERSION = "2"
AGENT = {"User-Agent": "system-readiness-check"}
CERTIFICATES = ("/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/ca-bundle.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem")
# target_sw values that can apply to a program installed on Windows
TARGETS = {"*", "-", "windows", "windows_10", "windows_11", "windows_server", "windows_nt", "x64", "x86"}
NETWORK = {tuple(name.split(":")) for names in platforms.CPES.values() for name in names}
# lists made before the tool knew network devices do not have this table
HARDWARE = "create table if not exists hardware(cve integer, product integer, models text)"
SCHEMA = """
create table meta(key text primary key, value text);
create table cves(id integer primary key, name text unique, score real, exploited integer default 0, disputed integer default 0, links text default '');
create table products(id integer primary key, part text, vendor text, product text, unique(part, vendor, product));
create table ranges(cve integer, product integer, exact text, startIncl text, startExcl text, endIncl text, endExcl text);
create index rangeProduct on ranges(product);
create index rangeCve on ranges(cve);
create index productName on products(product);
"""


class FeedError(Exception):
	"""A problem with the CVE list, worded for the person."""


def splitCpe(text):
	"""vendor, product and the rest of a CPE 2.3 name, unescaped."""
	parts = re.split(r"(?<!\\):", text)
	if len(parts) != 13:
		return None
	return [re.sub(r"\\(.)", r"\1", part) for part in parts[2:]]


def windowsRanges(record):
	"""The affected version ranges in one NVD record that can apply to a Windows computer."""
	found = set()
	for config in record.get("configurations", []):
		matches = [m for node in config.get("nodes", []) for m in node.get("cpeMatch", [])]
		names = [(m, splitCpe(m.get("criteria", ""))) for m in matches]
		names = [(m, n) for m, n in names if n]
		runsOn = [n for m, n in names if not m.get("vulnerable") and n[0] == "o"]
		if runsOn and not any(n[1] == "microsoft" and n[2].startswith("windows") for n in runsOn):
			continue
		for m, n in names:
			part, vendor, product, version, update, target = n[0], n[1], n[2], n[3], n[4], n[8]
			if not m.get("vulnerable") or target.lower() not in TARGETS:
				continue
			if part != "a" and not (part == "o" and vendor == "microsoft" and product.startswith("windows")):
				continue
			# "-" means the record names no version, and a beta or service pack cannot be told from an installed version number
			if version == "-" or (version != "*" and update not in ("*", "-")):
				continue
			limits = tuple(m.get(k) for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"))
			found.add((part, vendor, product, None if version == "*" else version) + limits)
	return found


def networkRanges(record):
	"""{range: the models it is limited to} for the network devices the tool knows."""
	found = {}
	for config in record.get("configurations", []):
		names = [(m, splitCpe(m.get("criteria", ""))) for node in config.get("nodes", []) for m in node.get("cpeMatch", [])]
		models = {n[2] for m, n in names if n and n[0] == "h"}
		for m, n in names:
			if not n or not m.get("vulnerable") or (n[1], n[2]) not in NETWORK or n[3] == "-":
				continue
			version = None if n[3] == "*" else n[3] + ("" if n[4] in ("*", "-") else "-" + n[4])
			key = (n[0], n[1], n[2], version) + tuple(m.get(k) for k in ("versionStartIncluding", "versionStartExcluding", "versionEndIncluding", "versionEndExcluding"))
			# one mention without models means every model
			found[key] = found.get(key, models) | models if models and found.get(key, models) else set()
	return found


def score(record):
	metrics = record.get("metrics", {})
	for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
		if metrics.get(key):
			best = sorted(metrics[key], key=lambda m: m.get("type") != "Primary")[0]
			return float(best.get("cvssData", {}).get("baseScore") or 0)
	return 0.0


def advisories(record):
	"""Up to two web addresses from the record that lead to the vendor's advisory, patch or release notes."""
	wanted = ("Vendor Advisory", "Patch", "Release Notes", "Mitigation")
	ranked = []
	for reference in record.get("references", []):
		address, tags = str(reference.get("url", "")), reference.get("tags") or []
		if re.fullmatch(r"https?://[^\s<>\"']{3,300}", address) and "Broken Link" not in tags:
			ranked += [(wanted.index(tag), address) for tag in tags if tag in wanted][:1]
	return "\n".join(dict.fromkeys(address for _, address in sorted(ranked)[:2]))


def records(stream):
	"""Yield each CVE of an NVD file without holding the whole file: the newest years are over 600 MB."""
	decoder = json.JSONDecoder()
	buffer = ""
	started = False
	ended = False
	while True:
		block = stream.read(CHUNK)
		buffer += block
		position = 0
		if not started:
			mark = re.search(r'"vulnerabilities"\s*:\s*\[', buffer)
			if mark:
				started, position = True, mark.end()
		while started and not ended:
			while position < len(buffer) and buffer[position] in " \r\n\t,":
				position += 1
			if position >= len(buffer):
				break
			if buffer[position] == "]":
				ended = True
				break
			try:
				item, position = decoder.raw_decode(buffer, position)
			except json.JSONDecodeError:
				# the rest of this record is in the next block
				break
			yield item["cve"]
		buffer = buffer[position:]
		if not block:
			if not ended:
				raise FeedError("An NVD file ended early.")
			return


def addRecords(db, stream):
	ids = {}
	count = 0
	db.execute(HARDWARE)
	for record in records(stream):
		name = record["id"]
		old = db.execute("select id from cves where name=?", (name,)).fetchone()
		if old:
			db.execute("delete from ranges where cve=?", old)
			db.execute("delete from hardware where cve=?", old)
			db.execute("delete from cves where id=?", old)
		if record.get("vulnStatus") == "Rejected":
			continue
		network = networkRanges(record)
		ranges = windowsRanges(record) | set(network)
		if not ranges:
			continue
		disputed = any("disputed" in tag.get("tags", []) for tag in record.get("cveTags", []))
		cve = db.execute("insert into cves(name, score, disputed, links) values(?,?,?,?)", (name, score(record), int(disputed), advisories(record))).lastrowid
		for item in ranges:
			key = item[:3]
			if key not in ids:
				db.execute("insert or ignore into products(part, vendor, product) values(?,?,?)", key)
				ids[key] = db.execute("select id from products where part=? and vendor=? and product=?", key).fetchone()[0]
			db.execute("insert into ranges values(?,?,?,?,?,?,?)", (cve, ids[key]) + item[3:])
		limited = {}
		for item, models in network.items():
			limited.setdefault(ids[item[:3]], []).append(models)
		db.executemany("insert into hardware values(?,?,?)", [(cve, product, "\n".join(sorted(set().union(*models)))) for product, models in limited.items() if all(models)])
		count += 1
	return count


def tlsContext():
	"""The system's trusted certificates. The bundled Python does not know where every Linux distribution keeps them."""
	context = ssl.create_default_context()
	if os.name != "nt" and not os.environ.get("SSL_CERT_FILE") and not context.cert_store_stats()["x509_ca"]:
		for path in CERTIFICATES:
			if os.path.isfile(path):
				context.load_verify_locations(path)
				break
	return context


def fetch(url, limit=MAX_DOWNLOAD):
	request = urllib.request.Request(url, headers=AGENT)
	with urllib.request.urlopen(request, timeout=60, context=tlsContext()) as reply:
		data = reply.read(limit + 1)
	if len(data) > limit:
		raise FeedError("A download was larger than expected: %s" % url)
	return data


def fetchFeed(name, folder):
	"""Download one NVD file and check it against the SHA-256 NVD publishes. Returns its path and its date."""
	for attempt in (1, 2, 3):
		meta = dict(line.split(":", 1) for line in fetch((NVD % name) + ".meta", 10_000).decode("ascii").split() if ":" in line)
		target = Path(folder) / (name + ".json.gz")
		target.write_bytes(fetch((NVD % name) + ".json.gz"))
		digest = hashlib.sha256()
		with gzip.open(target) as source:
			while block := source.read(CHUNK):
				digest.update(block)
		if digest.hexdigest().lower() == meta["sha256"].strip().lower():
			return target, datetime.fromisoformat(meta["lastModifiedDate"])
		# NVD swaps files on a schedule, so the two can briefly disagree
		time.sleep(5 * attempt)
	raise FeedError("The NVD file %s did not match its published checksum." % name)


SWAP_TRIES, SWAP_WAIT = 20, 6


def unique():
	"""Part of a file name, so computers that run the tool from one share never write to each other's work files."""
	return "%s-%d" % (re.sub(r"[^A-Za-z0-9-]+", "-", socket.gethostname())[:40], os.getpid())


def swap(work, path):
	"""Put a finished list in place. Another computer may have done the same a moment ago and be reading it."""
	date = info(work)["date"]
	for left in range(SWAP_TRIES, -1, -1):
		try:
			os.replace(work, path)
			return
		except PermissionError:
			# Windows does not replace a file that is open. A scan holds it for a few seconds
			if path.is_file() and info(path)["date"] >= date:
				return
			if not left:
				raise
			time.sleep(SWAP_WAIT)


def update(path, say=print, now=None, network=False):
	"""Bring the list at `path` up to date. The old list stays in place until the new one is complete.
	With `network`, a list from before the tool knew network devices is made anew."""
	path = Path(path)
	now = now or datetime.now(timezone.utc)
	path.parent.mkdir(parents=True, exist_ok=True)
	work = path.with_name("%s.%s.new" % (path.name, unique()))
	downloads = path.with_name("downloads-" + unique())
	downloads.mkdir(exist_ok=True)
	quick = False
	if path.is_file():
		try:
			have = info(path)
			quick = now - have["date"] < timedelta(days=QUICK_DAYS) and (have["network"] or not network)
		except FeedError:
			quick = False
	work.unlink(missing_ok=True)
	if quick:
		shutil.copyfile(path, work)
	names = ["modified"] if quick else [str(year) for year in range(FIRST_YEAR, now.year + 1)] + ["modified"]
	try:
		with closing(sqlite3.connect(work)) as db:
			if not quick:
				db.executescript(SCHEMA)
			newest = None
			for number, name in enumerate(names, 1):
				say("Downloading CVE data %d of %d (%s)" % (number, len(names), name))
				source, date = fetchFeed(name, downloads)
				newest = date
				with gzip.open(source, "rt", encoding="utf-8") as stream:
					addRecords(db, stream)
				db.commit()
				source.unlink()
			say("Downloading the known-exploited list")
			known = json.loads(fetch(KEV, 50_000_000))
			db.execute("update cves set exploited=0")
			db.executemany("update cves set exploited=1 where name=?", [(v["cveID"],) for v in known["vulnerabilities"]])
			db.executemany("insert or replace into meta values(?,?)", [("schema", SCHEMA_VERSION), ("date", newest.astimezone(timezone.utc).isoformat())] + ([] if quick else [("network", "1")]))
			db.commit()
			db.execute("vacuum")
		swap(work, path)
	finally:
		work.unlink(missing_ok=True)
		for left in downloads.glob("*.json.gz"):
			left.unlink()
		downloads.rmdir()
	return info(path)


def sample(records, date, path):
	"""A small list from simulated records, for simulations and tests."""
	path = Path(path)
	path.unlink(missing_ok=True)
	with closing(sqlite3.connect(path)) as db:
		db.executescript(SCHEMA)
		addRecords(db, io.StringIO(json.dumps({"vulnerabilities": [{"cve": record} for record in records]})))
		db.executemany("update cves set exploited=1 where name=?", [(r["id"],) for r in records if r.get("exploited")])
		db.executemany("insert into meta values(?,?)", [("schema", SCHEMA_VERSION), ("date", date), ("network", "1")])
		db.commit()
	return path


def address(path):
	"""The file as SQLite wants it: a server name has to stand in the path, not where a web address has its host."""
	text = Path(path).resolve().as_posix()
	return "file:" + ("//" + quote(text) if text.startswith("//") else "///" + quote(text.lstrip("/"), safe="/:"))


def openList(path):
	if not Path(path).is_file():
		raise FeedError("There is no CVE list yet.")
	# a list is only ever replaced whole, never changed in place, so no locks are needed. On a share they'd be slow or refused
	return sqlite3.connect(address(path) + "?mode=ro&immutable=1", uri=True)


def info(path):
	"""Date and size of a list. Raises FeedError when it is not a usable list."""
	try:
		with closing(openList(path)) as db:
			meta = dict(db.execute("select key, value from meta").fetchall())
			count = db.execute("select count(*) from cves").fetchone()[0]
			db.execute("select links from cves limit 1").fetchone()
			db.execute("select exact, startIncl, startExcl, endIncl, endExcl, product, cve from ranges limit 1").fetchone()
		if meta.get("schema") != SCHEMA_VERSION or not count:
			raise FeedError("The CVE list is from another version of this tool.")
		date = datetime.fromisoformat(meta["date"])
		if date.tzinfo is None:
			raise FeedError("The CVE list has no usable date.")
		return {"date": date, "count": count, "network": meta.get("network") == "1"}
	except (sqlite3.Error, KeyError, ValueError, TypeError) as error:
		raise FeedError("The CVE list cannot be read (%s)." % type(error).__name__) from error


def importList(source, path):
	"""Take over a list made on another computer (.db or .db.gz) after checking it."""
	path = Path(path)
	path.parent.mkdir(parents=True, exist_ok=True)
	work = path.with_name("%s.%s.new" % (path.name, unique()))
	try:
		with open(source, "rb") as probe:
			packed = probe.read(2) == b"\x1f\x8b"
		size = 0
		with (gzip.open if packed else open)(source, "rb") as reader, open(work, "wb") as out:
			while block := reader.read(CHUNK):
				size += len(block)
				if size > MAX_LIST:
					raise FeedError("That file is too large to be a CVE list.")
				out.write(block)
		result = info(work)
		os.replace(work, path)
		return result
	except (OSError, EOFError) as error:
		raise FeedError("That file cannot be read (%s)." % type(error).__name__) from error
	finally:
		work.unlink(missing_ok=True)


def main():
	if len(sys.argv) != 3 or sys.argv[1] != "build":
		print(__doc__)
		return 2
	result = update(sys.argv[2])
	print("%d CVEs, data date %s" % (result["count"], result["date"].isoformat()))
	return 0


if __name__ == "__main__":
	import crash_log
	sys.exit(crash_log.run("SystemReadiness", main))
