#!/usr/bin/env python3
# software: works out which CVEs apply to installed Windows programs and to the Windows build itself.
"""A program is matched to the CVE list through software_map.json first, then by its own name and publisher.
Programs that can't be matched are reported as such: they were not checked, which is not the same as safe.
"""

import json
import re
from contextlib import closing
from pathlib import Path

import cve_feed

MAP_FILE = Path(__file__).with_name("software_map.json")
VERSION = re.compile(r"\d+(?:\.\d+)+[a-z]?|\d+")
NOISE = re.compile(r"\([^)]*\)|\b(?:v?\d+(?:\.\d+)+[a-z]?|x64|x86|amd64|arm64|64-bit|32-bit|win64|version|release|en-us)\b", re.IGNORECASE)
EARLY = {"alpha", "beta", "rc", "pre", "preview", "dev"}


def versionKey(text):
	key = []
	for part in re.findall(r"\d+|[a-z]+", str(text).lower()):
		# 1.0rc1 comes before 1.0, and 1.1.1k after 1.1.1
		key.append((1, int(part)) if part.isdigit() else (0, 0) if part in EARLY else (2, part))
	return key


def compare(a, b):
	"""-1, 0 or 1. Missing parts count as zero, so 7 equals 7.0."""
	a, b = versionKey(a), versionKey(b)
	for index in range(max(len(a), len(b))):
		x = a[index] if index < len(a) else (1, 0)
		y = b[index] if index < len(b) else (1, 0)
		if x != y:
			return -1 if x < y else 1
	return 0


def isYear(text):
	first = re.match(r"\d+", text)
	return bool(first) and 1990 <= int(first.group(0)) <= 2100


def affected(version, row):
	"""True, False, or None when the record covers every version and names no fix, or counts in years while the program doesn't."""
	exact, startIncl, startExcl, endIncl, endExcl = row
	if not isYear(version) and any(limit and isYear(limit) for limit in row):
		return None
	if exact is not None:
		return compare(version, exact) == 0
	if not any((startIncl, startExcl, endIncl, endExcl)):
		return None
	return not (
		(startIncl and compare(version, startIncl) < 0) or (startExcl and compare(version, startExcl) <= 0)
		or (endIncl and compare(version, endIncl) > 0) or (endExcl and compare(version, endExcl) >= 0)
	)


def squash(text):
	return re.sub(r"[^a-z0-9]", "", text.lower())


def loadMap():
	return json.loads(MAP_FILE.read_text(encoding="utf-8"))["programs"]


def productsFor(db, item, table):
	"""(product ids, version, map entry) for an installed program. No ids means it isn't in the CVE list under a name we know."""
	name = item["name"].lower()
	shown = VERSION.search(item["version"])
	inName = re.search(r"\d+(?:\.\d+)+[a-z]?", item["name"], re.IGNORECASE)
	version = shown.group(0) if shown else inName.group(0) if inName else ""
	for entry in table:
		# "git" must not catch "github desktop"
		if name.startswith(entry["starts"]) and not name[len(entry["starts"]):][:1].isalnum():
			if entry.get("versionFrom") == "name":
				version = inName.group(0) if inName else ""
			ids = []
			for cpe in entry["cpe"]:
				vendor, product = cpe.split(":", 1)
				ids += [row[0] for row in db.execute("select id from products where part='a' and vendor=? and product=?", (vendor, product))]
			return ids, version, entry
	words = re.findall(r"[a-z0-9+#.\-]+", NOISE.sub(" ", name))
	words = [word.strip("-.") for word in words if word.strip("-.")]
	publisher = item["publisher"].lower()
	publisherWords = {squash(word) for word in publisher.split()}
	tries = set()
	for start in range(min(3, len(words))):
		for joiner in ("_", "-", ""):
			tries.add(joiner.join(words[start:]))
	ids = []
	for product in tries:
		for number, vendor in db.execute("select id, vendor from products where part='a' and product=?", (product,)):
			short = squash(re.sub(r"_project$", "", vendor))
			# a shared product name isn't enough: the vendor has to show up in the program's name or publisher too
			if len(short) > 1 and (squash(name).startswith(short) or squash(publisher).startswith(short) or short in publisherWords):
				ids.append(number)
	return ids, version, {}


def lookup(db, ids, version, build=None):
	"""(sure, unsure): CVEs whose range includes this version, and CVEs recorded against every version or in dispute.
	For Windows itself, `build` is the number every limit has to start with: some records list another release's build."""
	sure, unsure = {}, {}
	for number in ids:
		rows = db.execute(
			"select c.name, c.score, c.exploited, c.disputed, c.links, r.exact, r.startIncl, r.startExcl, r.endIncl, r.endExcl"
			" from ranges r join cves c on c.id=r.cve where r.product=?", (number,))
		for name, score, exploited, disputed, links, *limits in rows:
			if build and any(limit and not limit.startswith(build) for limit in limits):
				continue
			hit = affected(version, limits)
			if hit is False:
				continue
			cve = {"id": name, "score": score, "exploited": bool(exploited), "fixed": limits[4], "after": limits[3], "links": links.splitlines()}
			if hit and not disputed:
				sure[name] = cve
			else:
				unsure[name] = cve
	return sure, {name: cve for name, cve in unsure.items() if name not in sure}


def windowsProduct(info):
	if info["server"]:
		year = re.search(r"\b(20\d\d)\b", info["name"])
		return "windows_server_" + year.group(1) if year else None
	major = re.search(r"Windows (\d+)", info["name"])
	return "windows_%s_%s" % (major.group(1), info["release"]) if major and info["release"] else None


def merge(hits):
	"""One program often shows up as several installed parts. The same product and version counts once, under its plainest name."""
	found = {}
	for hit in hits:
		old = found.get(hit["key"])
		if old is None:
			found[hit["key"]] = hit
		elif (hit["hidden"], len(hit["name"])) < (old["hidden"], len(old["name"])):
			hit["parts"] = old["parts"] + 1
			found[hit["key"]] = hit
		else:
			old["parts"] += 1
	merged = list(found.values())
	for hit in merged:
		# a newer copy beside this one means that the old one can simply go
		major = hit["version"].split(".")[0]
		newer = [other["version"] for other in merged if other["key"][0] == hit["key"][0] and other["version"].split(".")[0] == major and compare(other["version"], hit["version"]) > 0]
		hit["newer"] = max(newer, key=versionKey) if newer and not hit["windows"] else ""
	return merged


def scan(path, programs, info):
	"""Compare everything with the list. Returns {"hits": [...], "unmatched": [names], "matched": count, "hidden": count of unmatched parts the system hides}."""
	table = loadMap()
	hits, unmatched, matched, hidden = [], [], 0, 0
	with closing(cve_feed.openList(path)) as db:
		product = windowsProduct(info)
		ids = [row[0] for row in db.execute("select id from products where part='o' and vendor='microsoft' and product=?", (product,))]
		if ids:
			matched += 1
			sure, unsure = lookup(db, ids, info["version"], info["version"].rpartition(".")[0] + ".")
			hits.append({"name": info["name"], "version": info["version"], "sure": sure, "unsure": unsure, "windows": True, "entry": {}, "key": ("windows",), "hidden": False, "parts": 1})
		else:
			unmatched.append(info["name"])
		for item in programs:
			ids, version, entry = productsFor(db, item, table)
			if not ids or not version:
				if item["hidden"]:
					hidden += 1
				else:
					unmatched.append(("%s %s" % (item["name"], "" if item["version"] in item["name"] else item["version"])).strip())
				continue
			matched += 1
			sure, unsure = lookup(db, ids, version)
			hits.append({"name": item["name"], "version": version, "sure": sure, "unsure": unsure, "windows": False, "entry": entry, "key": (tuple(sorted(ids)), version), "hidden": item["hidden"], "parts": 1})
	return {"hits": [hit for hit in merge(hits) if hit["sure"] or hit["unsure"]], "unmatched": unmatched, "matched": matched, "hidden": hidden}
