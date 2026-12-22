#!/usr/bin/env python3
# build_support_dates: refreshes support_dates.json from endoflife.date. Run by the maintainer before a release, never by the tool.
import json
import sys
from pathlib import Path

import cve_feed

SOURCE = "https://endoflife.date/api/%s.json"
# os-release ID: pages on endoflife.date (a later page wins only when its date is later)
LINUX = {
	"ubuntu": ["ubuntu"], "debian": ["debian"], "rhel": ["rhel"], "rocky": ["rocky-linux"], "almalinux": ["almalinux"],
	"centos": ["centos", "centos-stream"], "ol": ["oracle-linux"], "amzn": ["amazon-linux"], "fedora": ["fedora"],
	"sles": ["sles"], "opensuse-leap": ["opensuse"],
}


def rows(page):
	for row in json.loads(cve_feed.fetch(SOURCE % page, 5_000_000)):
		later = row.get("extendedSupport")
		yield row["cycle"], row["eol"], later if isinstance(later, str) else None, row.get("latest", "")


def main():
	linux = {}
	for name, pages in LINUX.items():
		linux[name] = {}
		for page in pages:
			for cycle, end, later, _ in rows(page):
				if isinstance(end, str) and end > linux[name].get(cycle, [""])[0]:
					linux[name][cycle] = [end, later]
	windows = []
	for cycle, end, later, build in rows("windows"):
		kind = "iot-ltsc" if "iot" in cycle else "ltsc" if cycle.endswith("-lts") else "enterprise" if cycle.endswith("-e") else "home-pro" if cycle.endswith("-w") else "all"
		windows.append([build, kind, end, later])
	for cycle, end, later, build in rows("windows-server"):
		windows.append([build, "server-sac" if cycle.endswith(("-sac", "-ac")) else "server", end, later])
	target = Path(__file__).with_name("support_dates.json")
	target.write_text(json.dumps({"linux": linux, "windows": windows}, separators=(",", ":")) + "\n", encoding="utf-8", newline="\n")
	print("Wrote", target.name)
	return 0


if __name__ == "__main__":
	import crash_log
	sys.exit(crash_log.run("SystemReadiness", main))
