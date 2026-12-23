#!/usr/bin/env python3
# certificate: turns a passing result into a PDF.
import getpass
import os
import re
from datetime import datetime
from pathlib import Path

import crash_log
import fixes
import gates
import pdf_writer

NAVY, GREEN, AMBER, GRAY, LIGHT = "#1F3A5F", "#15803D", "#B45309", "#6B7280", "#F3F4F6"
MAX_ITEMS = 15


class NotPassed(Exception):
	"""Asked for a certificate of a system that did not pass."""


def userName():
	try:
		return getpass.getuser()
	except (OSError, KeyError, ImportError) as error:
		crash_log.record("The user name could not be read", error)
		return "unknown"


def reached(result):
	return " over " + result["via"] if result["via"] else ""


def fileName(result):
	name = re.sub(r"[^A-Za-z0-9._-]+", "-", result["system"]).strip("-.") or "system"
	return "%s%s-%s-%s.pdf" % ("SIMULATED-" if result["simulated"] else "", "readiness" if result["passed"] else "fix-list", name[:80], datetime.fromisoformat(result["time"]).strftime("%Y%m%d-%H%M"))


def build(result):
	if not result["passed"]:
		raise NotPassed("Only a system that passes every gate gets a certificate.")
	user = userName()
	when = datetime.fromisoformat(result["time"])
	shown = when.strftime("%Y-%m-%d %H:%M ") + "UTC" + when.isoformat()[-6:]
	warnings = gates.warnings(result)
	checked = [gate for gate in result["gates"] if gate["status"] != gates.NA]
	doc = pdf_writer.Doc("System readiness certificate: " + result["system"], user, "%s, checked %s. Shows the state at that moment." % (result["system"], shown))
	doc.rect(0, pdf_writer.HEIGHT - 14, pdf_writer.WIDTH, 14, NAVY)
	if result["simulated"]:
		doc.text("SIMULATION: this is not a real system", 13, True, "#B91C1C", center=True, gap=6)
	doc.text("System Readiness Certificate", 25, True, NAVY, center=True, gap=16)
	doc.text(result["system"], 20, True, center=True, gap=2)
	doc.text(result["os"], 11, ink=GRAY, center=True, gap=18)
	doc.rect(pdf_writer.MARGIN, doc.y - 46, pdf_writer.WIDTH - 2 * pdf_writer.MARGIN, 46, GREEN)
	line = "PASSED ALL %d GATES" % len(checked) if len(checked) > 1 else "PASSED ITS ONLY GATE"
	doc.put((pdf_writer.WIDTH - pdf_writer.textWidth(line, 18, True)) / 2, doc.y - 30, line, 18, True, "#FFFFFF")
	doc.y -= 60
	doc.text("%s. Checked %s by %s%s." % (gates.plural(len(warnings), "warning") if warnings else "No warnings", shown, user, reached(result)), 10, ink=GRAY, center=True, gap=14)
	doc.text("Gates", 13, True, NAVY)
	for number, gate in enumerate(checked):
		doc.room(20)
		doc.y -= 20
		if number % 2 == 0:
			doc.rect(pdf_writer.MARGIN, doc.y - 6, pdf_writer.WIDTH - 2 * pdf_writer.MARGIN, 20, LIGHT)
		passed = gate["status"] == gates.PASS
		doc.put(pdf_writer.MARGIN + 8, doc.y, pdf_writer.wrap(gate["name"], 10, 290)[0], 10, True)
		doc.put(pdf_writer.MARGIN + 310, doc.y, "Passed" if passed else "Passed with a warning", 10, True, GREEN if passed else AMBER)
	doc.y -= 22
	doc.text("Warnings", 13, True, NAVY)
	if not warnings:
		doc.text("None were found.")
	for name, finding in warnings:
		doc.text("%s: %s" % (name, finding["text"]), 10, True, AMBER, gap=2)
		for item in finding["items"][:MAX_ITEMS]:
			doc.text("- " + item, 9, x=pdf_writer.MARGIN + 12, gap=0)
		if len(finding["items"]) > MAX_ITEMS:
			doc.text("- and %d more" % (len(finding["items"]) - MAX_ITEMS), 9, x=pdf_writer.MARGIN + 12, gap=0)
		doc.y -= 6
	if result["off"]:
		doc.y -= 6
		doc.text("Gates turned off in the settings: %s." % ", ".join(result["off"]), 9, ink=GRAY)
	return doc.data()


def fixList(result):
	"""A PDF to work from: everything that failed, why it matters, the steps and the links."""
	user = userName()
	shown = datetime.fromisoformat(result["time"]).strftime("%Y-%m-%d %H:%M ") + "UTC" + result["time"][-6:]
	doc = pdf_writer.Doc("System readiness fix list: " + result["system"], user, "%s, checked %s. Not a certificate." % (result["system"], shown))
	doc.rect(0, pdf_writer.HEIGHT - 14, pdf_writer.WIDTH, 14, "#B91C1C")
	if result["simulated"]:
		doc.text("SIMULATION: this is not a real system", 13, True, "#B91C1C", gap=6)
	doc.text("Fix list for " + result["system"], 22, True, NAVY, gap=2)
	doc.text(result["os"], 11, ink=GRAY, gap=2)
	doc.text("Checked %s by %s%s. This system has not passed. Work through the red items, then run the checks again." % (shown, user, reached(result)), 10, ink=GRAY, gap=4)
	doc.text(fixes.ADMIN, 10, ink=GRAY, gap=12)
	order = {gates.RED: 0, gates.WARNING: 1}
	for gate in sorted((g for g in result["gates"] if g["status"] in order), key=lambda g: order[g["status"]]):
		doc.room(70)
		doc.text("%s: %s" % ("Blocked" if gate["status"] == gates.RED else "Warning", gate["name"]), 14, True, "#B91C1C" if gate["status"] == gates.RED else AMBER, gap=2)
		if gate["why"]:
			doc.text(gate["why"], 10, ink=GRAY, gap=6)
		for finding in gate["findings"]:
			if finding["severity"] == gates.NOTE:
				continue
			doc.room(45)
			doc.text(finding["text"], 10, True, gap=2)
			for item in finding["items"][:MAX_ITEMS]:
				doc.text("- " + item, 9, ink=GRAY, x=pdf_writer.MARGIN + 12, gap=0)
			if len(finding["items"]) > MAX_ITEMS:
				doc.text("- and %d more" % (len(finding["items"]) - MAX_ITEMS), 9, ink=GRAY, x=pdf_writer.MARGIN + 12, gap=0)
			doc.y -= 3
			for number, step in enumerate(finding["fix"], 1):
				doc.text("%d. %s" % (number, step), 10, x=pdf_writer.MARGIN + 12, gap=2)
			for label, address in finding["links"]:
				doc.text("%s: %s" % (label, address), 9, ink="#1D4ED8", x=pdf_writer.MARGIN + 12, gap=1)
			doc.y -= 9
	return doc.data()


def write(data, path):
	path = Path(path)
	work = path.with_name(path.name + ".new")
	try:
		work.write_bytes(data)
		os.replace(work, path)
	finally:
		work.unlink(missing_ok=True)
	return path


def save(result, path):
	return write(build(result), path)
