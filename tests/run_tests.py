#!/usr/bin/env python3
# Offline tests: simulated systems, simulated CVEs, no network. Run: python tests/run_tests.py
import threading
import base64
import contextlib
import copy
import gzip
import io
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import certificate
import cve_feed
import fixes
import gates
import fleet
import history
import outputs
import pdf_writer
import readiness
import remote
import software
import system_access

sys.path.insert(0, str(ROOT / "tests"))
from network_tests import *
from systems_tests import *

SCENARIOS = ROOT / "tests" / "scenarios"
PLAIN = ROOT / "tests" / "settings.ini"
NOT_FACING = {"cloudflare": {"facing": "no"}}


def scenario(name):
	return readiness.loadScenario(SCENARIOS / (name + ".json"))


def byId(result):
	return {gate["id"]: gate for gate in result["gates"]}


def onlyGate(kind, options, severity="red", **more):
	return gates.cleanSettings({"version": 1, "gates": [dict({"id": "x", "name": "Test gate", "type": kind, "severity": severity, "options": options}, **more)]})


class Runs(unittest.TestCase):
	def expect(self, name, passed, **statuses):
		result = gates.run(gates.defaults(), scenario(name), NOT_FACING)
		self.assertEqual(result["passed"], passed, name)
		found = {ident.replace("-", "_"): gate["status"] for ident, gate in byId(result).items()}
		for ident, status in statuses.items():
			self.assertEqual(found[ident], status, "%s: %s" % (name, ident))
		return byId(result)

	def testPasses(self):
		for name in ("windows-pass", "ubuntu-pass", "debian-pass", "rhel-pass", "amazon-pass"):
			self.expect(name, True, crowdstrike="pass", system_updates="pass", known_cves="pass", cloudflare="pass", zscaler="pass", tanium="pass", cribl="pass")

	def testMissingCriblOnlyWarns(self):
		self.expect("windows-pass-with-warnings", True, cribl="warning", known_cves="warning", tanium="pass")

	def testWindowsBlocked(self):
		found = self.expect("windows-blocked", False, crowdstrike="red", system_updates="red", known_cves="red", zscaler="red", tanium="red", cribl="warning")
		text = json.dumps(found["known-cves"])
		for cve in ("CVE-2099-10001", "CVE-2099-10002", "CVE-2099-10003"):
			self.assertIn(cve, text)
		# fixed version range not reached, and an Android-only record
		self.assertNotIn("CVE-2099-10004", text)
		self.assertNotIn("CVE-2099-10005", text)
		self.assertIn("restart", found["system-updates"]["summary"])
		self.assertNotIn("Preview driver", json.dumps(found["system-updates"]))

	def testUbuntuFindsSecurityFixHiddenByNewerUpdate(self):
		found = self.expect("ubuntu-blocked", False, crowdstrike="red", tanium="red", cribl="warning", known_cves="red")
		names = " ".join(found["known-cves"]["findings"][0]["items"])
		self.assertIn("curl", names)
		self.assertIn("openssl", names)
		self.assertNotIn("tzdata", names)

	def testAmazonLooksPastItsLockedRelease(self):
		found = self.expect("amazon-blocked", False, known_cves="red", system_updates="red", crowdstrike="red")
		self.assertIn("--releasever=latest", json.dumps(found["system-updates"]["findings"][0]["fix"]))
		self.expect("amazon2-blocked", False, known_cves="red", system_updates="red")

	def testRpmAndZypper(self):
		found = self.expect("rhel-blocked", False, known_cves="red", system_updates="red")
		self.assertEqual(found["system-updates"]["findings"][1]["items"], ["python3 3.9.25-2.el9"])
		self.expect("fedora-blocked", False, known_cves="red")
		found = self.expect("suse-blocked", False, known_cves="red")
		self.assertEqual(found["known-cves"]["findings"][0]["items"], ["SUSE-SLE-2026-4001"])


class WorkstationOrServer(unittest.TestCase):
	def linux(self, chassis="", target="multi-user.target", release="ID=ubuntu\n"):
		return system_access.role(system_access.SimSystem({"platform": "linux", "files": {"/etc/os-release": release, "/sys/class/dmi/id/chassis_type": chassis}, "commands": {"systemctl get-default": [0, target + "\n"]}}))

	def testLinux(self):
		self.assertEqual(self.linux("10\n"), "workstation")
		self.assertEqual(self.linux("3\n", "graphical.target"), "workstation")
		# a tower without a desktop, a rack server with one, a virtual machine, and nothing to go by
		self.assertEqual(self.linux("3\n"), "server")
		self.assertEqual(self.linux("23\n", "graphical.target"), "server")
		self.assertEqual(self.linux("1\n", "graphical.target"), "server")
		self.assertEqual(self.linux(), "server")
		self.assertEqual(self.linux("10\n", release="VARIANT_ID=server\n"), "server")
		self.assertEqual(self.linux(release='VARIANT_ID="workstation"\n'), "workstation")

	def testWindows(self):
		self.assertEqual(system_access.role(scenario("windows-pass")), "server")
		system = scenario("windows-workstation-pass")
		self.assertEqual(system_access.role(system), "workstation")
		system = scenario("windows-workstation-pass")
		del system.data["registry"][r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"]["InstallationType"]
		self.assertEqual(system_access.role(system), "server")

	def testCloudflareIsOnlyForServers(self):
		# no answers at all: nobody is asked on a workstation
		result = gates.run(gates.defaults(), scenario("windows-workstation-pass"), {})
		self.assertTrue(result["passed"], result)
		gate = byId(result)["cloudflare"]
		self.assertEqual((gate["status"], gate["summary"]), ("na", "Not checked on a workstation."))
		self.assertEqual(result["role"], "workstation")
		self.assertIn("Windows 11", result["os"])
		self.assertTrue(result["os"].endswith(", workstation"))
		self.assertEqual(byId(gates.run(gates.defaults(), scenario("windows-pass"), {}))["cloudflare"]["status"], "red")

	def testAGateCanBeForWorkstationsOnly(self):
		settings = onlyGate("file", {"linuxPaths": ["/nope"], "windowsPaths": ["/nope"]}, role="workstation")
		self.assertEqual(byId(gates.run(settings, scenario("windows-workstation-pass"), {}))["x"]["status"], "red")
		# nothing left to check is not a pass
		result = gates.run(settings, scenario("windows-pass"), {})
		self.assertEqual((byId(result)["x"]["status"], result["passed"]), ("na", False))
		with self.assertRaises(gates.SettingsError):
			onlyGate("file", {}, role="laptop")

	def testOlderSettingsAndRecordsStillWork(self):
		raw = copy.deepcopy(gates.defaults())
		for gate in raw["gates"]:
			del gate["role"]
		self.assertEqual({gate["role"] for gate in gates.cleanSettings(raw)["gates"]}, {"both"})
		result = gates.run(gates.defaults(), scenario("windows-pass"), NOT_FACING)
		self.assertEqual(history.cleanResult(result)["role"], "server")
		del result["role"]
		self.assertEqual(history.cleanResult(result)["role"], "")

	def testZscaler(self):
		system = scenario("windows-pass")
		stopped = system.data["commands"]["sc query ZSATunnel"]
		stopped[1] = stopped[1].replace("4  RUNNING", "1  STOPPED")
		self.assertEqual(byId(gates.run(gates.defaults(), system, NOT_FACING))["zscaler"]["status"], "warning")
		system = scenario("ubuntu-pass")
		del system.data["commands"]["systemctl show -p LoadState -p ActiveState zstunnel"]
		gate = byId(gates.run(gates.defaults(), system, NOT_FACING))["zscaler"]
		self.assertEqual(gate["status"], "red")
		self.assertNotIn("ZSATunnel in services.msc", json.dumps(gate))


class NeverPassesUnchecked(unittest.TestCase):
	"""Anything that cannot be measured has to count as failed."""

	def status(self, system, ident):
		return byId(gates.run(gates.defaults(), system, NOT_FACING))[ident]["status"]

	def testUpdateSearchFails(self):
		for answer in ([1, "Exception from HRESULT: 0x8024402C"], [0, "garbage"], None):
			system = scenario("windows-pass")
			system.data["commands"]["windowsupdate"] = answer
			self.assertEqual(self.status(system, "system-updates"), "red")

	def testOldOrMissingCveList(self):
		system = scenario("windows-pass")
		system.data["now"] = "2027-01-20T12:00:00+00:00"
		self.assertEqual(self.status(system, "known-cves"), "red")
		system = scenario("windows-pass")
		system.data["cveList"] = str(ROOT / "no-such-list.db")
		self.assertEqual(self.status(system, "known-cves"), "red")

	def testOldOrMissingPackageLists(self):
		for times in ({}, {"/var/lib/apt/lists/*security*Release": "2026-11-01T00:00:00+00:00"}):
			system = scenario("ubuntu-pass")
			system.data["times"] = times
			self.assertEqual(self.status(system, "system-updates"), "red")
			self.assertEqual(self.status(system, "known-cves"), "red")

	def testRepositoryWithoutAdvisories(self):
		system = scenario("rhel-pass")
		system.data["commands"]["dnf -q updateinfo list --all"] = [0, ""]
		self.assertEqual(self.status(system, "known-cves"), "red")

	def testRepositoryUnreachable(self):
		system = scenario("rhel-pass")
		system.data["commands"]["dnf -q updateinfo list --security"] = [1, "Error: Failed to download metadata"]
		self.assertEqual(self.status(system, "known-cves"), "red")

	def testNoPackageManager(self):
		system = scenario("ubuntu-pass")
		del system.data["commands"]["apt --version"]
		self.assertEqual(self.status(system, "known-cves"), "red")

	def testOutOfSupport(self):
		system = scenario("ubuntu-pass")
		system.data["files"]["/etc/os-release"] = system.data["files"]["/etc/os-release"].replace("24.04", "20.04")
		self.assertEqual(self.status(system, "system-updates"), "red")

	def testGateThatCrashes(self):
		with mock.patch.dict(gates.CHECKS, crowdstrike=lambda *args: 1 / 0):
			self.assertEqual(self.status(scenario("windows-pass"), "crowdstrike"), "red")

	def testUnreadableService(self):
		system = scenario("windows-pass")
		system.data["commands"]["sc query csagent"] = [5, "[SC] OpenService FAILED 5:\n\nAccess is denied."]
		self.assertEqual(self.status(system, "crowdstrike"), "red")

	def testNoGatesNoPass(self):
		self.assertFalse(gates.run({"version": 1, "gates": []}, scenario("windows-pass"), {})["passed"])
		self.assertFalse(gates.run(onlyGate("question", {"question": "Ok?"}, platform="linux"), scenario("windows-pass"), {})["passed"])


class Cloudflare(unittest.TestCase):
	def check(self, answers, **data):
		system = scenario("windows-pass")
		system.data.update(data)
		return byId(gates.run(gates.defaults(), system, {"cloudflare": answers}))["cloudflare"]

	def testAnswers(self):
		self.assertEqual(self.check({})["status"], "red")
		self.assertEqual(self.check({"facing": "yes"})["status"], "red")
		self.assertEqual(self.check({"facing": "yes", "done": "no"})["status"], "red")
		self.assertEqual(self.check({"facing": "yes", "done": "yes"})["status"], "warning")
		self.assertEqual(self.check({"facing": "no"}, address="8.8.8.8")["status"], "warning")

	def testOnline(self):
		given = {"facing": "yes", "done": "yes", "host": "www.example.com", "online": True}
		inside, outside = {"www.example.com": ["104.16.1.1"]}, {"www.example.com": ["8.8.8.8"]}
		self.assertEqual(self.check(given, dns=inside, web={"www.example.com": {"cf-ray": "1", "server": "cloudflare"}})["status"], "pass")
		self.assertEqual(self.check(given, dns=inside)["status"], "warning")
		self.assertEqual(self.check(given, dns=outside)["status"], "red")
		self.assertEqual(self.check(given, dns={"www.example.com": ["10.1.1.1"]})["status"], "warning")
		self.assertEqual(self.check(dict(given, host="a b; rm"))["status"], "red")

	def testTunnel(self):
		given = {"facing": "yes", "done": "yes"}
		system = scenario("windows-pass")
		commands = dict(system.data["commands"], **{"sc query cloudflared": system.data["commands"]["sc query cribl"]})
		self.assertEqual(self.check(given, commands=commands, tunnels={"20241": {"readyConnections": 4}})["status"], "pass")
		self.assertEqual(self.check(given, commands=commands, tunnels={"20241": {"readyConnections": 0}})["status"], "red")
		self.assertEqual(self.check(given, commands=commands)["status"], "warning")


class AddedGates(unittest.TestCase):
	def status(self, kind, options, system="windows-pass", answers=None, severity="red", **data):
		system = scenario(system)
		system.data.update(data)
		return gates.run(onlyGate(kind, options, severity), system, {"x": answers or {}})["gates"][0]["status"]

	def testKinds(self):
		self.assertEqual(self.status("software", {"programName": "7-zip", "minVersion": "25.0"}), "pass")
		self.assertEqual(self.status("software", {"programName": "7-zip", "minVersion": "26.0"}), "red")
		self.assertEqual(self.status("software", {"programName": "7-zip", "mustBe": "absent"}), "red")
		self.assertEqual(self.status("software", {"programName": "nothing"}, severity="warning"), "warning")
		self.assertEqual(self.status("file", {"windowsPaths": [r"C:\x"]}, paths=[r"C:\x"]), "pass")
		self.assertEqual(self.status("file", {"windowsPaths": [r"C:\x"], "mustBe": "absent"}, paths=[r"C:\x"]), "red")
		self.assertEqual(self.status("file", {"linuxPaths": ["/x"]}), "red")
		self.assertEqual(self.status("port", {"port": 23, "mustBe": "closed"}), "pass")
		self.assertEqual(self.status("port", {"port": 23, "mustBe": "closed"}, openPorts=[23]), "red")
		self.assertEqual(self.status("registry", {"key": "K", "valueName": "V", "expected": "1"}, registry={"K": {"V": 1}}), "pass")
		self.assertEqual(self.status("registry", {"key": "K", "valueName": "V", "expected": "1"}), "red")
		self.assertEqual(self.status("registry", {"key": "K", "valueName": "V"}, system="ubuntu-pass"), "na")
		self.assertEqual(self.status("question", {"question": "Backups on?"}, answers={"answer": "yes"}), "pass")
		self.assertEqual(self.status("question", {"question": "Backups on?"}, answers={"answer": "no"}), "red")
		self.assertEqual(self.status("question", {"question": "Backups on?"}), "red")
		self.assertEqual(self.status("agent", {"windowsServices": ["cribl"]}), "pass")
		self.assertEqual(self.status("agent", {}), "red")

	def testChangingSeverity(self):
		settings = gates.defaults()
		flip = {"tanium": "warning", "crowdstrike": "warning", "cribl": "red"}
		for gate in settings["gates"]:
			gate["severity"] = flip.get(gate["id"], gate["severity"])
		found = byId(gates.run(settings, scenario("windows-blocked"), NOT_FACING))
		self.assertEqual([found[k]["status"] for k in flip], ["warning", "warning", "red"])

	def testRemovedAndDisabled(self):
		settings = gates.defaults()
		settings["gates"] = [gate for gate in settings["gates"] if gate["id"] != "tanium"]
		settings["gates"][0]["enabled"] = False
		result = gates.run(settings, scenario("windows-blocked"), NOT_FACING)
		self.assertFalse({"tanium", "crowdstrike"} & set(byId(result)))
		self.assertEqual(result["off"], ["CrowdStrike agent"])

	def testAcceptedCve(self):
		settings = gates.defaults()
		next(g for g in settings["gates"] if g["id"] == "known-cves")["options"]["accepted"] = ["CVE-2099-10001 vendor fix due"]
		found = byId(gates.run(settings, scenario("windows-blocked"), NOT_FACING))["known-cves"]
		self.assertNotIn("CVE-2099-10001", json.dumps(found["findings"][0]))
		self.assertTrue(any("vendor fix due" in json.dumps(f) and f["severity"] == "warning" for f in found["findings"]))


class Settings(unittest.TestCase):
	def testRoundTripAndBackup(self):
		with tempfile.TemporaryDirectory() as folder:
			path = Path(folder) / "gates.json"
			settings = gates.defaults()
			gates.save(settings, path)
			settings["gates"].pop()
			gates.save(settings, path)
			self.assertEqual(gates.load(path)[0], settings)
			self.assertEqual(len(json.loads((Path(folder) / "gates.json.bak").read_text(encoding="utf-8"))["gates"]), len(gates.defaults()["gates"]))

	def testBadSettingsAreRefused(self):
		good = gates.defaults()
		def broken(change):
			raw = copy.deepcopy(good)
			change(raw)
			return raw
		bad = [
			[], {"version": 9, "gates": []}, broken(lambda s: s["gates"].append(s["gates"][0])),
			broken(lambda s: s["gates"][0].update(severity="none")), broken(lambda s: s["gates"][0].update(type="command")),
			broken(lambda s: s["gates"][1]["options"].update(maxAgeDays=10 ** 9)), broken(lambda s: s["gates"][1]["options"].update(maxAgeDays=float("nan"))),
			broken(lambda s: s["gates"][0]["options"].update(extra=1)), broken(lambda s: s["gates"][0].update(name="x" * 5000)),
		]
		for raw in bad:
			with self.assertRaises(gates.SettingsError):
				gates.cleanSettings(raw)
		with tempfile.TemporaryDirectory() as folder:
			path = Path(folder) / "gates.json"
			path.write_text("{broken", encoding="utf-8")
			with self.assertRaises(gates.SettingsError):
				gates.load(path)

	def testMapAndTables(self):
		self.assertTrue(all(entry["starts"] == entry["starts"].lower() and (entry["cpe"] or entry["note"]) for entry in software.loadMap()))
		self.assertGreater(len(gates.cloudflareNetworks()), 10)


class Versions(unittest.TestCase):
	def testOrder(self):
		for low, high in (("1.9", "1.10"), ("1.1.1", "1.1.1k"), ("1.0rc1", "1.0"), ("8.6", "8.6.1"), ("10.0.20348.999", "10.0.20348.1000")):
			self.assertEqual((software.compare(low, high), software.compare(high, low)), (-1, 1))
		self.assertEqual(software.compare("7", "7.0.0"), 0)

	def testNamesDontOverreach(self):
		system = scenario("windows-pass")
		from contextlib import closing
		with closing(cve_feed.openList(system.cveList())) as db:
			for name, publisher in (("Chrome Remote Tool", "Example Corp"), ("Github Desktop", "GitHub, Inc.")):
				self.assertEqual(software.productsFor(db, {"name": name, "version": "1.0", "publisher": publisher}, software.loadMap())[0], [])


class FakeNvd:
	"""Stands in for cve_feed.fetch: serves simulated feeds and counts what was asked."""

	def __init__(self, records, corrupt=False):
		body = json.dumps({"vulnerabilities": [{"cve": r} for r in records]}).encode()
		self.packed, self.asked = gzip.compress(body), []
		digest = __import__("hashlib").sha256(b"" if corrupt else body).hexdigest()
		self.meta = ("lastModifiedDate:%s\r\nsha256:%s\r\n" % (datetime.now(timezone.utc).isoformat(timespec="seconds"), digest.upper())).encode()

	def __call__(self, url, limit=0):
		self.asked.append(url)
		if url.endswith(".meta"):
			return self.meta
		if url.endswith(".gz"):
			return self.packed
		return json.dumps({"vulnerabilities": [{"cveID": "CVE-2099-10002"}]}).encode()


class Feed(unittest.TestCase):
	def setUp(self):
		self.records = json.loads((SCENARIOS / "windows-pass.json").read_text(encoding="utf-8"))["cveRecords"]
		self.folder = tempfile.TemporaryDirectory()
		self.path = Path(self.folder.name) / "cve.db"

	def tearDown(self):
		self.folder.cleanup()

	def testFullThenQuickUpdate(self):
		nvd = FakeNvd(self.records)
		with mock.patch.object(cve_feed, "fetch", nvd):
			self.assertEqual(cve_feed.update(self.path, lambda text: None)["count"], 4)
			full = len(nvd.asked)
			nvd.asked.clear()
			self.assertEqual(cve_feed.update(self.path, lambda text: None)["count"], 4)
			self.assertEqual(len(nvd.asked), 3)
		self.assertGreater(full, 40)
		self.assertEqual([p.name for p in Path(self.folder.name).iterdir()], ["cve.db"])

	def testBadChecksumKeepsOldList(self):
		cve_feed.sample(self.records, "2026-01-01T00:00:00+00:00", self.path)
		before = self.path.read_bytes()
		with mock.patch.object(cve_feed, "fetch", FakeNvd(self.records, corrupt=True)), mock.patch.object(cve_feed.time, "sleep"):
			with self.assertRaises(cve_feed.FeedError):
				cve_feed.update(self.path, lambda text: None)
		self.assertEqual(self.path.read_bytes(), before)

	def testImport(self):
		source = cve_feed.sample(self.records, "2026-12-21T00:00:00+00:00", Path(self.folder.name) / "other.db")
		packed = Path(self.folder.name) / "other.db.gz"
		packed.write_bytes(gzip.compress(source.read_bytes()))
		self.assertEqual(cve_feed.importList(packed, self.path)["count"], 4)
		packed.write_bytes(b"not a list")
		with self.assertRaises(cve_feed.FeedError):
			cve_feed.importList(packed, self.path)
		self.assertEqual(cve_feed.info(self.path)["count"], 4)

	def testRunRefreshesOldListAndSurvivesNoNetwork(self):
		cve_feed.sample(self.records, "2026-01-01T00:00:00+00:00", self.path)
		system = scenario("windows-pass")
		system.simulated = False
		with mock.patch.object(gates, "feedPath", return_value=self.path), mock.patch.object(gates, "feedTarget", return_value=self.path):
			with mock.patch.object(cve_feed, "fetch", side_effect=OSError("no network")):
				self.assertIn("could not be downloaded", gates.refreshFeed(gates.defaults(), system, lambda text: None))
			with mock.patch.object(cve_feed, "fetch", FakeNvd(self.records)):
				self.assertEqual(gates.refreshFeed(gates.defaults(), system, lambda text: None), "")
		self.assertGreater(cve_feed.info(self.path)["date"].year, 2025)


class Advice(unittest.TestCase):
	def testEveryFailureSaysWhyAndHow(self):
		for path in SCENARIOS.glob("*.json"):
			for answers in ({}, {"facing": "yes", "done": "no"}, {"facing": "yes", "done": "yes"}):
				for gate in gates.run(gates.defaults(), scenario(path.stem), {"cloudflare": answers})["gates"]:
					for finding in gate["findings"]:
						if finding["severity"] != "note":
							self.assertTrue(finding["fix"] and gate["why"], "%s: %s" % (path.stem, finding["text"]))
							self.assertTrue(finding["fix"] == [step for step in finding["fix"] if step.strip()])

	def testStepsFitTheSystem(self):
		text = lambda name: json.dumps(gates.run(gates.defaults(), scenario(name), NOT_FACING))
		self.assertIn("sudo apt update && sudo apt full-upgrade", text("ubuntu-blocked"))
		self.assertIn("dpkg -i taniumclient", text("ubuntu-blocked"))
		self.assertIn("sudo dnf upgrade --refresh", text("rhel-blocked"))
		self.assertIn("RHSA-2026:0997", text("rhel-blocked"))
		self.assertIn("sudo yum update", text("amazon2-blocked"))
		self.assertNotIn("sudo", text("windows-blocked"))
		for name in ("ubuntu-blocked", "amazon-blocked"):
			self.assertNotIn("services.msc", text(name))

	def testCveStepsNameTheVersion(self):
		found = byId(gates.run(gates.defaults(), scenario("windows-blocked"), NOT_FACING))["known-cves"]["findings"][0]
		self.assertIn("150.0.7000.10", " ".join(found["fix"]))
		self.assertIn("https://nvd.nist.gov/vuln/detail/CVE-2099-10001", [address for _, address in found["links"]])

	def testOnlyWebLinks(self):
		self.assertEqual(fixes.cleanLinks([("a", "file:///etc/passwd"), ("b", "javascript:x"), ("c", "https://example.com/x"), ("d", "https://example.com/x")]), [("c", "https://example.com/x")])


class Records(unittest.TestCase):
	def setUp(self):
		self.folder = tempfile.TemporaryDirectory()
		self.home = Path(self.folder.name)
		patch = mock.patch.object(history, "folders", return_value=(self.home / "a", self.home / "b"))
		patch.start()
		self.addCleanup(self.folder.cleanup)
		self.addCleanup(patch.stop)

	def testRoundTripWithCertificate(self):
		result = gates.run(gates.defaults(), scenario("windows-pass-with-warnings"), NOT_FACING)
		path = history.save(result)
		string = path.read_text(encoding="ascii").strip()
		self.assertRegex(string, r"^[A-Za-z0-9+/]+=*$")
		again, pdf = history.decode(string)
		self.assertEqual(json.loads(json.dumps(again)), json.loads(json.dumps(result)))
		self.assertTrue(pdf.startswith(b"%PDF-"))
		self.assertNotEqual(history.save(result), path)
		blocked = gates.run(gates.defaults(), scenario("ubuntu-blocked"), NOT_FACING)
		self.assertIsNone(history.decode(history.encode(blocked))[1])
		history.save(blocked)
		(self.home / "a" / "junk.txt").write_text("not a record", encoding="ascii")
		self.assertEqual(sorted(row[1]["system"] for row in history.listAll()), ["db02", "web01", "web01"])

	def testBrokenStrings(self):
		import base64
		good = history.encode(gates.run(gates.defaults(), scenario("windows-pass"), NOT_FACING))
		pack = lambda value: base64.b64encode(gzip.compress(json.dumps(value).encode())).decode()
		for bad in ("", "hello", good[:200], pack([]), pack({"format": 9}), pack({"format": 1, "result": {}, "certificate": None}), base64.b64encode(gzip.compress(b"0" * (history.MAX_UNPACKED + 10))).decode()):
			with self.assertRaises(history.RecordError):
				history.decode(bad)

	def testBlockedRecordCantCarryCertificate(self):
		import base64
		raw = json.loads(gzip.decompress(base64.b64decode(history.encode(gates.run(gates.defaults(), scenario("windows-pass"), NOT_FACING)))))
		raw["result"]["gates"][0]["status"] = "red"
		with self.assertRaises(history.RecordError):
			history.decode(base64.b64encode(gzip.compress(json.dumps(raw).encode())).decode())

	def testReadOnlyFolderFallsBack(self):
		(self.home / "a").write_text("a file where the folder should be", encoding="ascii")
		self.assertEqual(history.save(gates.run(gates.defaults(), scenario("windows-pass"), NOT_FACING)).parent.name, "b")


class Certificates(unittest.TestCase):
	def testFixList(self):
		data = certificate.fixList(gates.run(gates.defaults(), scenario("windows-blocked"), {}))
		self.assertTrue(data.startswith(b"%PDF-") and data.endswith(b"%%EOF\n"))
		self.assertGreater(data.count(b"/Type /Page "), 1)

	def testOnlyForPassing(self):
		with self.assertRaises(certificate.NotPassed):
			certificate.build(gates.run(gates.defaults(), scenario("windows-blocked"), NOT_FACING))

	def testContents(self):
		result = gates.run(gates.defaults(), scenario("windows-pass-with-warnings"), NOT_FACING)
		texts = []
		plain = pdf_writer.literal
		with mock.patch.object(pdf_writer, "literal", lambda text: texts.append(str(text)) or plain(text)):
			data = certificate.build(result)
		self.assertTrue(data.startswith(b"%PDF-") and data.endswith(b"%%EOF\n"))
		joined = " ".join(texts)
		for wanted in ("web01", "Windows Server 2022 Standard", "PASSED ALL 7 GATES", "Cribl agent was not found", "Example Line of Business App", "SIMULATION"):
			self.assertIn(wanted, joined)

	def testLongAndOddText(self):
		result = gates.run(gates.defaults(), scenario("windows-pass-with-warnings"), NOT_FACING)
		result["system"] = "web(01)\\ \u4e2d " + "x" * 300
		result["gates"][0]["findings"] = [{"severity": "warning", "text": "long " * 200, "items": ["y" * 400] * 40}] * 5
		self.assertGreater(certificate.build(result).count(b"/Type /Page "), 1)
		self.assertRegex(certificate.fileName(result), r"^[A-Za-z0-9._-]+\.pdf$")


class Matching(unittest.TestCase):
	def testYearsAndDatesArentVersions(self):
		self.assertIsNone(software.affected("1.43.6", (None, None, None, None, "2020-06-15")))
		self.assertIsNone(software.affected("17.9", (None, None, None, "2021", None)))
		self.assertTrue(software.affected("2021.01", (None, None, None, None, "2022-01-09")))
		self.assertFalse(software.affected("2025.2.0", (None, None, None, "2024.1", None)))
		self.assertTrue(software.affected("17.9", (None, None, None, None, "18.0")))

	def testPartsOfOneProgramCountOnce(self):
		record = lambda name, end: {"id": name, "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:python:python:*:*:*:*:*:*:*:*", "versionEndExcluding": end}]}]}], "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.0}}]}}
		with tempfile.TemporaryDirectory() as folder:
			path = cve_feed.sample([record("CVE-2099-1", "3.13.15"), record("CVE-2099-2", "3.13.5")], "2099-01-01T00:00:00+00:00", Path(folder) / "cve.db")
			item = lambda name, hidden: {"name": name, "version": "3.13.1150.0", "publisher": "Python Software Foundation", "hidden": hidden}
			parts = [item("Python 3.13.1 Core Interpreter (64-bit)", True), item("Python 3.13.1 (64-bit)", False), item("Python 3.13.1 Test Suite (64-bit)", True), dict(item("Python 3.13.16 (64-bit)", False), version="3.13.16150.0")]
			found = software.scan(path, parts, system_access.facts(scenario("windows-pass")))
		self.assertEqual([(hit["name"], len(hit["sure"]), hit["newer"], hit["parts"]) for hit in found["hits"]], [("Python 3.13.1 (64-bit)", 2, "3.13.16", 3)])

	def testVisualStudioAndPostgres(self):
		names = {entry["starts"]: entry["cpe"] for entry in software.loadMap()}
		self.assertEqual(names["visual studio build tools 2019"], ["microsoft:visual_studio_2019"])
		self.assertEqual(names["postgresql"], ["postgresql:postgresql"])

	def testAddressOfASharedList(self):
		if os.name == "nt":
			self.assertEqual(cve_feed.address("//server/share/data/cve.db"), "file:////server/share/data/cve.db")
			self.assertRegex(cve_feed.address("C:/a b/cve.db"), r"^file:///C:/a%20b/cve.db$")
		else:
			self.assertEqual(cve_feed.address("/a b/cve.db"), "file:///a%20b/cve.db")


class OtherSystems(unittest.TestCase):
	def testTargets(self):
		self.assertEqual(remote.splitTarget("web01"), ("web01", None, ""))
		self.assertEqual(remote.splitTarget("me@192.0.2.10:2222"), ("192.0.2.10", 2222, "me"))
		self.assertEqual(remote.splitTarget("2001:db8::1"), ("2001:db8::1", None, ""))
		self.assertEqual(remote.splitTarget("[2001:db8::1]:22"), ("2001:db8::1", 22, ""))
		self.assertEqual(remote.checkUser("CORP\\some.one"), "CORP\\some.one")
		for wrong in ("", "-oProxyCommand=x", "a b", "web01;ls", "web01:99999", "-l@web01"):
			with self.assertRaises(remote.ConnectError, msg=wrong):
				remote.splitTarget(wrong)

	def testTroubleIsExplained(self):
		self.assertIn("rebuilt", remote.sshTrouble(["WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!", "Host key verification failed."], "web01"))
		self.assertIn("user name", remote.sshTrouble(["me@web01: Permission denied (publickey,password)."], "web01"))

	def same(self, other, *questions):
		here = system_access.RealSystem()
		for name, *args in questions:
			self.assertEqual(getattr(other, name)(*args), getattr(here, name)(*args), (name, args))
		self.assertEqual(system_access.facts(other), system_access.facts(here))

	@unittest.skipIf(os.name == "nt", "needs a Linux shell")
	def testLinuxAnswersAreTheSame(self):
		with tempfile.TemporaryDirectory() as folder:
			odd = Path(folder) / "it is & [1] \u4e2d.txt"
			odd.write_text("first\nsecond '\"`$(id)", encoding="utf-8")
			other = remote.RemoteLinux("here", "SSH", lambda: remote.Channel(["sh"]))
			other.channel.send(remote.LINUX_READY)
			other.channel.wait("@@ready", 10)
			try:
				self.same(
					other, ("hostname",), ("isAdmin",), ("exists", "/etc/os-release"), ("exists", "/etc/*-release"), ("exists", "/nope/*"), ("exists", str(odd).replace("[1]", "?1?")), ("readText", str(odd)), ("readText", "/nope"),
					("newest", "/nope*"), ("run", "printf", "%s", "a b $HOME;"), ("run", "sh", "-c", "exit 7"), ("run", "no-such-program"))
				self.assertEqual(other.newest("/etc/os-*", "/etc/pass*"), system_access.RealSystem().newest("/etc/os-*", "/etc/pass*").replace(microsecond=0))
				self.assertEqual(other.run("sleep", "5", timeout=1), (None, "no answer within 1 seconds"))
				self.assertEqual(other.run("sh", "-c", "head -c 300000 /dev/zero | tr '\\0' x"), (0, "x" * 300000))
				with socket.create_server(("127.0.0.1", 0)) as server:
					port = server.getsockname()[1]
					self.assertTrue(other.portOpen(port))
				self.assertFalse(other.portOpen(port))
				self.assertIsNone(other.tunnelReady(port))
			finally:
				other.close()
			with self.assertRaises(system_access.ConnectionLost):
				other.run("true")

	@unittest.skipUnless(os.name == "nt", "needs Windows PowerShell")
	def testWindowsAnswersAreTheSame(self):
		def opener():
			channel = remote.Channel([remote.powershellProgram(), "-NoProfile", "-NonInteractive", "-Command", "-"], env=system_access.plainEnvironment(), creationflags=subprocess.CREATE_NO_WINDOW)
			channel.send("'@@ready'")
			channel.wait("@@ready", 60)
			return channel
		other = remote.RemoteWindows("here", "SSH", opener)
		self.assertEqual(other.hostname(), system_access.RealSystem().hostname())
		key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
		try:
			self.same(
				other, ("isAdmin",), ("exists", r"%SystemRoot%\System32\notepad.exe"), ("exists", r"C:\nope\it's"), ("registry", key), ("registry", key, "CurrentBuild"), ("registry", key, "Nope"), ("registry", r"SOFTWARE\Nope\Nope"), ("localAddress",))
			self.assertEqual(other.run("sc", "query", "NoSuchService")[0], 1060)
			self.assertEqual(gates.serviceState(other, "EventLog"), "running")
			self.assertEqual(other.run("powershell", "-Command", "<# x #>\n'{\"a\": 1}'")[1].strip(), '{"a": 1}')
			self.assertEqual(other.run("powershell", "-Command", "throw 'no good'"), (1, "no good"))
			mine = {(item["name"], item["version"]) for item in system_access.RealSystem().programs()}
			self.assertEqual(mine, {(item["name"], item["version"]) for item in other.programs()})
			with socket.create_server(("127.0.0.1", 0)) as server:
				port = server.getsockname()[1]
				self.assertTrue(other.portOpen(port))
			self.assertFalse(other.portOpen(port))
		finally:
			other.close()

	def testWindowsQuestionsAreRunNotOnlyBuilt(self):
		"""A script block that is only named answers with its own text."""
		sent = []
		class Shell:
			lock, count, errors = threading.Lock(), 0, []
			def send(self, line):
				sent.append(line)
			def wait(self, mark, timeout):
				return base64.b64encode(b'{"ok": true, "value": 5}').decode()
			def close(self):
				pass
		for wrap in ({}, {"wrap": "Invoke-Command -Session $s -ScriptBlock %s"}):
			self.assertEqual(remote.RemoteWindows("here", "SSH", Shell, **wrap).ask("5"), 5)
		self.assertIn("$r = & ([scriptblock]::Create(", sent[0])
		self.assertIn("$r = Invoke-Command -Session $s -ScriptBlock ([scriptblock]::Create(", sent[1])

	def testPowerShell7DoesNotLeakIn(self):
		with mock.patch.dict(os.environ, {"PSModulePath": "x", "KEEP": "y"}):
			plain = system_access.plainEnvironment(MORE="z")
		self.assertNotIn("PSMODULEPATH", {key.upper() for key in plain})
		self.assertEqual((plain["KEEP"], plain["MORE"]), ("y", "z"))

	def testLostConnectionStopsTheRun(self):
		system = scenario("ubuntu-pass")
		system.exists = mock.Mock(side_effect=system_access.ConnectionLost("gone"))
		with self.assertRaises(system_access.ConnectionLost):
			gates.run(gates.defaults(), system, NOT_FACING)


class Outputs(unittest.TestCase):
	def setUp(self):
		self.folder = tempfile.TemporaryDirectory()
		self.addCleanup(self.folder.cleanup)
		self.place = Path(self.folder.name)
		patch = mock.patch.object(outputs, "machineFolder", lambda: self.place / "machine")
		patch.start()
		self.addCleanup(patch.stop)

	def ini(self, text):
		path = self.place / "settings.ini"
		path.write_text(text, encoding="utf-8")
		return path

	def scheduled(self, name, text, *more):
		with mock.patch.object(sys, "argv", ["readiness", "--scheduled", "--simulate", str(SCENARIOS / (name + ".json")), "--settings", str(self.ini(text)), *more]), contextlib.redirect_stdout(io.TextIOWrapper(io.BytesIO())), contextlib.redirect_stderr(io.TextIOWrapper(io.BytesIO())):
			try:
				return readiness.main()
			finally:
				gates.sharedList, gates.mayDownload = None, True

	@unittest.skipUnless((ROOT / ".gitignore").exists(), "only for the source: a copy in use has its own settings")
	def testShippedFileIsTheStandard(self):
		self.assertEqual(outputs.load(ROOT / "settings.ini"), outputs.STANDARD)

	def testMistakesAreNamed(self):
		for text, word in (("[output]\nfolders = x", "folders"), ("[out]\na = b", "[out]"), ("[output]\nformats = pdf", "formats"), ("[output]\nname = report", "name"), ("[output]\nname = ..\\{system}", "name"), ("[run]\ndownload_cves = maybe", "download_cves"), ("[run]\nmax_delay_minutes = -1", "max_delay"), ("nonsense", "cannot be read")):
			with self.assertRaises(gates.SettingsError) as caught:
				outputs.load(self.ini(text))
			self.assertIn(word, str(caught.exception))

	def testAnswersByName(self):
		ini = outputs.load(self.ini("[answers]\ncloudflare.facing = no\n[answers WEB*]\ncloudflare.facing = yes\n"))
		self.assertEqual(outputs.answersFor(ini, "web07"), ["cloudflare.facing=yes"])
		self.assertEqual(outputs.answersFor(ini, "db01"), ["cloudflare.facing=no"])

	def testScheduledRunWritesEverything(self):
		text = "[output]\nfolder = %s\nformats = base64, json, csv, certificate, fixlist\nname = {system}\n[answers]\ncloudflare.facing = no\n" % (self.place / "share")
		self.assertEqual(self.scheduled("windows-pass-with-warnings", text), 0)
		names = {path.name for path in (self.place / "share").iterdir()}
		self.assertEqual(names, {"SIMULATED-web01.txt", "SIMULATED-web01.json", "SIMULATED-web01.csv", "SIMULATED-web01.pdf"})
		whole = json.loads((self.place / "share" / "SIMULATED-web01.json").read_text(encoding="utf-8"))
		self.assertEqual((whole["format"], whole["version"], whole["status"], whole["exit_code"], whole["blocked"]), ("system-readiness-result", 1, "passed", 0, []))
		last = json.loads((self.place / "machine" / "last.json").read_text())
		self.assertEqual((last["status"], last["blocked_count"], last["warning_count"]), ("passed", 0, 2))
		self.assertEqual(self.scheduled("windows-blocked", text), 1)
		self.assertIn("How to fix it", json.loads((self.place / "machine" / "last.json").read_text())["fix"])
		self.assertTrue((self.place / "share" / "SIMULATED-web01-fix-list.pdf").is_file())

	def testUnansweredIsBlockedNotGuessed(self):
		self.assertEqual(self.scheduled("windows-pass", "[output]\nfolder = %s\n" % (self.place / "share")), 1)
		self.assertEqual(json.loads((self.place / "machine" / "last.json").read_text())["blocked"], "Cloudflare")

	def testReportsWaitWhenTheShareIsGone(self):
		blocker = self.place / "share"
		blocker.write_text("in the way")
		text = "[output]\nfolder = %s\nname = {system}\n[answers]\ncloudflare.facing = no\n" % blocker
		self.assertEqual(self.scheduled("windows-pass", text), 0)
		self.assertTrue((self.place / "machine" / "waiting" / "SIMULATED-web01.txt").is_file())
		blocker.unlink()
		self.assertEqual(self.scheduled("ubuntu-pass", text), 0)
		self.assertEqual(len(list(blocker.glob("*.txt"))), 2)
		self.assertEqual(list((self.place / "machine" / "waiting").iterdir()), [])

	def testBrokenSettingsAreReported(self):
		self.assertEqual(self.scheduled("windows-pass", "[run]\nnope = 1"), 2)
		last = json.loads((self.place / "machine" / "last.json").read_text())
		self.assertEqual((last["status"], last["passed"]), ("error", False))
		self.assertIn("nope", last["fix"])

	def testSkipsWhenRecent(self):
		(self.place / "machine").mkdir()
		(self.place / "machine" / "last.json").write_text(json.dumps({"status": "passed", "checked_at": datetime.now(timezone.utc).isoformat()}))
		text = "[output]\nfolder = %s\n[run]\nmin_hours_between = 5\n" % (self.place / "share")
		self.assertEqual(self.scheduled("windows-blocked", text), 0)
		self.assertFalse((self.place / "share").exists())
		self.assertEqual(self.scheduled("windows-blocked", text, "--now"), 1)

	def testOverview(self):
		share = self.place / "share"
		for name in ("windows-pass", "windows-blocked", "ubuntu-blocked", "debian-pass"):
			result = gates.run(gates.defaults(), scenario(name), NOT_FACING)
			result["system"] = {"windows-pass": "<b>one</b>", "windows-blocked": "=two"}.get(name, name)
			outputs.put(share, name + ".txt", outputs.content("base64", result))
		(share / "junk.txt").write_text("junk")
		(self.place / "all.csv").write_text("name\nubuntu-blocked.example.com\nmissing01,extra\n")
		rows, unreadable, paths = fleet.write(share, self.place, fleet.expectedFrom(self.place / "all.csv")[1:], 0)
		self.assertEqual([(row["system"], row["state"]) for row in rows], [("missing01", "silent"), ("=two", "blocked"), ("ubuntu-blocked", "blocked"), ("<b>one</b>", "passed"), ("debian-pass", "passed")])
		self.assertEqual(unreadable, 1)
		page = paths[1].read_text(encoding="utf-8")
		self.assertNotIn("<b>one</b>", page)
		self.assertIn("&lt;b&gt;one&lt;/b&gt;", page)
		self.assertIn("'=two", paths[0].read_text(encoding="utf-8-sig"))
		later = datetime.now(timezone.utc) + timedelta(days=5000)
		self.assertEqual({row["state"] for row in fleet.collect(share, (), 30, later)[0]}, {"blocked", "old"})


APP = ROOT / "foundry" / "app"


@unittest.skipUnless(APP.is_dir(), "the Foundry app is not in this copy")
class FoundryApp(unittest.TestCase):
	SCRIPTS = {"readiness_windows": "script.ps1", "readiness_linux": "script.sh"}

	def schema(self, script, which):
		return json.loads((APP / "rtr-scripts" / script / (which + "_schema.json")).read_text(encoding="utf-8"))

	def testManifestAndFilesAgree(self):
		text = (APP / "manifest.yml").read_text(encoding="utf-8")
		for path in re.findall(r"path: ((?:workflows|rtr-scripts)/\S+)", text):
			self.assertTrue((APP / path).exists(), path)
		self.assertEqual(len(list((APP / "workflows").iterdir())), text.count("path: workflows/"))
		for script, file in self.SCRIPTS.items():
			self.assertIn("name: %s" % script, text)
			self.assertLess((APP / "rtr-scripts" / script / file).stat().st_size, 40_000)
		for path in (APP / "workflows").iterdir():
			self.assertIn("name: " + path.stem.replace("_", " "), path.read_text(encoding="utf-8"))

	def testWorkflowsOnlyReadDeclaredFields(self):
		# a field that is not in the output schema stops the install
		for path in (APP / "workflows").iterdir():
			text = path.read_text(encoding="utf-8")
			used = re.findall(r"(\w+)\.RTR\.App_(\w+?)\.(\w+)", text)
			self.assertTrue(used)
			for node, script, field in used:
				self.assertIn(field, self.schema(script, "output")["properties"], path.name)
				self.assertRegex(text, r"(?s)\b%s:\n.*?id: rtr_scripts\.%s\b" % (node, script))
			names = set(re.findall(r"^\s*(\w+):\n(?=\s+(?:id|next|expression|for):)", text, re.MULTILINE))
			for block in re.findall(r"(?:next|else):\n((?:\s+- \w+\n)+)", text):
				for target in re.findall(r"- (\w+)", block):
					self.assertIn(target, names, path.name)

	def fits(self, script, line):
		self.assertEqual(line.strip().count("\n"), 0)
		answer, schema = json.loads(line), self.schema(script, "output")
		kinds = {"string": str, "boolean": bool, "integer": int}
		self.assertEqual(set(answer), set(schema["properties"]))
		for name, value in answer.items():
			self.assertIs(type(value), kinds[schema["properties"][name]["type"]], name)
		return answer

	@unittest.skipIf(os.name == "nt", "needs a Linux shell")
	def testLinuxScript(self):
		path = APP / "rtr-scripts" / "readiness_linux" / "script.sh"
		with tempfile.TemporaryDirectory() as folder:
			def start(value, owner=os.getuid()):
				done = subprocess.run(["sh", str(path), value], capture_output=True, text=True, env=dict(os.environ, READINESS_FOLDER=folder, READINESS_OWNER=str(owner)), timeout=60)
				return self.fits("readiness_linux", done.stdout)
			self.assertEqual(start('{"action":"read"}')["status"], "missing")
			with mock.patch.object(outputs, "machineFolder", lambda: Path(folder)):
				outputs.rememberLast(gates.run(gates.defaults(), scenario("ubuntu-blocked"), NOT_FACING), [])
				answer = start('{"action": "read", "tool_path": ""}')
				self.assertEqual((answer["status"], answer["passed"], answer["age_hours"]), ("blocked", False, 0))
				self.assertIn("How to fix it", answer["fix"])
				self.assertEqual(start('{"action":"read"}', 54321)["status"], "untrusted")
				outputs.rememberTrouble("no \"good\"")
				self.assertEqual(start('{"action":"read"}')["fix"], 'no "good"')
			self.assertEqual(start('{"action":"start","tool_path":"relative"}')["status"], "error")
			self.assertEqual(start('{"action":"start","tool_path":"/nope"}')["status"], "error")
			self.assertEqual(start("{}")["status"], "error")
			tool = Path(folder) / "tool"
			tool.mkdir()
			(tool / "system-readiness.sh").write_text('echo "$@" > "%s/ran"\n' % folder)
			self.assertEqual(start('{"action":"start","tool_path":"%s"}' % tool)["status"], "started")
			end = time.monotonic() + 10
			while not (Path(folder) / "ran").exists() and time.monotonic() < end:
				time.sleep(0.05)
			self.assertEqual((Path(folder) / "ran").read_text().strip(), "--scheduled --now")

	@unittest.skipUnless(os.name == "nt", "needs Windows PowerShell")
	def testWindowsScript(self):
		path = APP / "rtr-scripts" / "readiness_windows" / "script.ps1"
		with tempfile.TemporaryDirectory() as folder:
			def start(value):
				command = "& ([scriptblock]::Create([IO.File]::ReadAllText('%s'))) '%s'" % (path, value)
				done = subprocess.run([remote.powershellProgram(), "-NoProfile", "-NonInteractive", "-Command", command], capture_output=True, text=True, env=system_access.plainEnvironment(ProgramData=folder), timeout=60)
				return self.fits("readiness_windows", done.stdout)
			self.assertEqual(start('{"action":"read"}')["status"], "missing")
			with mock.patch.object(outputs, "machineFolder", lambda: Path(folder) / "SystemReadiness"):
				outputs.rememberLast(gates.run(gates.defaults(), scenario("windows-blocked"), NOT_FACING), [])
			# written by a normal account, so it must not count. An admin account's files belong to the Administrators group
			self.assertIn(start('{"action":"read"}')["status"], ("untrusted", "blocked"))
			self.assertEqual(start('{"action":"start","tool_path":"relative"}')["status"], "error")
			self.assertEqual(start("{}")["status"], "error")


class CommandLine(unittest.TestCase):
	def start(self, *args):
		return subprocess.run([sys.executable, str(ROOT / "tools" / "readiness.py"), "--no-save", "--settings", str(PLAIN), *args], stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)

	def testExitCodesAndCertificate(self):
		with tempfile.TemporaryDirectory() as folder:
			target = Path(folder) / "c.pdf"
			good = ("--cli", "--simulate", str(SCENARIOS / "windows-pass.json"), "--answer", "cloudflare.facing=no", "--certificate", str(target))
			self.assertEqual(self.start(*good).returncode, 0)
			self.assertTrue(target.is_file())
			self.assertEqual(self.start(*good).returncode, 2)
			self.assertEqual(self.start(*good, "--force").returncode, 0)
			blocked = Path(folder) / "b.pdf"
			self.assertEqual(self.start("--cli", "--simulate", str(SCENARIOS / "windows-blocked.json"), "--certificate", str(blocked)).returncode, 1)
			self.assertFalse(blocked.exists())
			self.assertEqual(self.start("--cli", "--answer", "nope.nope=1").returncode, 2)

	def testJsonForPrograms(self):
		done = self.start("--json", "-", "--simulate", str(SCENARIOS / "windows-blocked.json"))
		self.assertEqual((done.returncode, json.loads(done.stdout)["status"]), (1, "blocked"))
		done = self.start("--json", "-", "--simulate", "nope.json")
		self.assertEqual((done.returncode, json.loads(done.stdout)["status"]), (2, "error"))
		done = self.start("--json", "-", "--remote", "a b")
		self.assertEqual((done.returncode, json.loads(done.stdout)["status"]), (2, "error"))


	def testGuideWalksThrough(self):
		def walk(name, typed):
			with tempfile.TemporaryDirectory() as folder:
				done = subprocess.run([sys.executable, str(ROOT / "tools" / "readiness.py"), "--guide", "--no-save", "--settings", str(PLAIN), "--certificate", folder, "--simulate", str(SCENARIOS / (name + ".json"))], input=typed, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
				return done, list(Path(folder).iterdir())
		done, files = walk("amazon-blocked", "maybe\nno\n" + "\n" * 5 + "q\n")
		self.assertEqual((done.returncode, files), (1, []), done.stderr)
		self.assertIn("1 of 5", done.stdout)
		self.assertIn("5 of 5", done.stdout)
		done, files = walk("debian-pass", "no\n")
		self.assertEqual((done.returncode, len(files)), (0, 1), done.stderr)


class ThisComputer(unittest.TestCase):
	"""Read-only calls on the machine the tests run on: whatever it has, nothing may crash."""

	def testRealSystemAnswers(self):
		system = system_access.RealSystem()
		info = system_access.facts(system)
		self.assertTrue(info["hostname"] and info["os"])
		self.assertEqual(gates.serviceState(system, "no-such-service-here"), "missing")
		self.assertFalse(system.exists("no-such-file-here"))
		if system.windows:
			self.assertEqual(gates.serviceState(system, "EventLog"), "running")
			self.assertGreater(info["build"], 7000)
			self.assertGreater(len(system.programs()), 0)
			self.assertIsNotNone(gates.supportEnd(system, info, False))


class Window(unittest.TestCase):
	def setUp(self):
		try:
			import tkinter
			self.root = tkinter.Tk()
		except (ImportError, RuntimeError) as error:
			self.skipTest("no window here: %s" % error)
		except Exception as error:
			if type(error).__name__ != "TclError":
				raise
			self.skipTest("no window here: %s" % error)
		import types
		import window
		self.errors = []
		self.root.report_callback_exception = lambda kind, error, trace: self.errors.append(error)
		self.folder = tempfile.TemporaryDirectory()
		self.path = Path(self.folder.name) / "gates.json"
		patch = mock.patch.object(history, "folders", return_value=(Path(self.folder.name) / "history", Path(self.folder.name) / "other"))
		patch.start()
		self.addCleanup(patch.stop)
		self.window = window.Window(self.root, types.SimpleNamespace(config=str(self.path), ini=outputs.load(PLAIN), remote=None, user=""), scenario("windows-pass-with-warnings"))

	def tearDown(self):
		if hasattr(self, "window"):
			self.window.close()
			self.folder.cleanup()
			self.assertEqual(self.errors, [])

	def finish(self):
		import time
		end = time.monotonic() + 30
		self.root.update()
		while self.window.busy and time.monotonic() < end:
			self.root.update()
			time.sleep(0.02)
		self.root.update()

	def answer(self, value):
		self.window.answers["cloudflare"]["facing"] = value
		self.window.drawQuestions()

	def testRunAndStaleResult(self):
		w = self.window
		self.assertEqual(str(w.saveButton["state"]), "disabled")
		self.answer("no")
		w.runChecks()
		self.finish()
		self.assertTrue(w.result["passed"])
		self.assertEqual(str(w.saveButton["state"]), "normal")
		w.answered(w.answers["cloudflare"], "facing", "yes")
		self.assertIsNone(w.result)
		self.assertEqual(str(w.saveButton["state"]), "disabled")

	def testPastChecks(self):
		w = self.window
		w.answers["cloudflare"]["facing"] = "no"
		for name in ("windows-blocked", "windows-pass-with-warnings"):
			w.system = scenario(name)
			w.runChecks()
			self.finish()
		self.assertEqual(str(w.saveButton["text"]), "Save certificate")
		w.openPast()
		self.finish()
		past = w.editor
		self.assertEqual(len(past.rows), 2)
		for item in past.rows:
			past.table.selection_set(item)
			self.root.update()
			self.assertIsNotNone(past.shown)
		past.copy()
		past.paste()
		self.assertIn("is not added", str(past.status["text"]))
		with mock.patch("tkinter.messagebox.showerror") as told:
			past.openString("nonsense")
			self.assertTrue(told.called)
		past.leave()
		self.assertIsNone(w.editor)

	def testOneScreenAtATime(self):
		w = self.window
		for name in ("dashboard", "past", "gates", "check", "gates", "past", "dashboard", "check"):
			w.screens[name].invoke()
			open = w.editor
			# a second press must not put a second screen into the window
			w.screens[name].invoke()
			self.assertIs(w.editor, open)
			self.root.update()
			# the menu and one screen
			self.assertEqual((w.open, len(self.root.pack_slaves())), (name, 2))
			self.assertEqual([key for key, button in w.screens.items() if str(button["style"]).startswith("Open")], [name])
		w.openEditor()
		w.editor.add("question")
		with mock.patch("tkinter.messagebox.askyesno", return_value=False):
			w.openPast()
		self.assertEqual(w.open, "gates")
		with mock.patch("tkinter.messagebox.askyesno", return_value=True):
			w.openPast()
		self.assertEqual(w.open, "past")

	def testSmallestWindowShowsEveryButton(self):
		w = self.window
		self.root.geometry("%dx%d" % self.root.minsize())
		self.root.deiconify()
		self.root.update()
		for button in w.feedButtons + [w.runButton, w.saveButton] + list(w.screens.values()):
			self.assertGreaterEqual(button.winfo_width(), button.winfo_reqwidth(), button.cget("text"))
		# the list has the fullest row of buttons
		w.openSystems()
		w.editor.showList({})
		w.editor.allButton.pack(side="left")
		self.root.update()
		for button in (w.editor.allButton, w.editor.blockButton, w.editor.removeButton):
			self.assertGreaterEqual(button.winfo_width(), button.winfo_reqwidth(), button.cget("text"))

	def testConnectWithoutAnAddressSaysSo(self):
		w = self.window
		w.askSystem()
		box, fields, go = w.form
		go()
		self.assertTrue(box.winfo_exists())
		texts = [str(child.cget("text")) for child in box.winfo_children()[0].winfo_children() if child.winfo_class() == "TLabel"]
		self.assertIn("Fill in the host name or IP address first.", texts)
		box.destroy()

	def testHoverHelp(self):
		import widgets
		tips = []
		def walk(widget):
			for child in widget.winfo_children():
				if child.winfo_class() in ("TButton", "Checkbutton") and "<Enter>" in child.bind():
					tips.append(child)
				walk(child)
		walk(self.window.main)
		self.assertGreaterEqual(len(tips), 6)
		self.root.update()
		tip = widgets.Tip(self.window.runButton, "Hello")
		tip.show()
		self.root.update()
		self.assertTrue(tip.box.winfo_viewable())
		tip.hide()
		self.assertIsNone(tip.box)

	def testEditor(self):
		w = self.window
		w.openEditor()
		editor = w.editor
		for index in range(6):
			editor.select(index)
			self.assertTrue(editor.keep())
		editor.add("question")
		with mock.patch("tkinter.messagebox.showwarning") as warned:
			editor.save()
			self.assertTrue(warned.called)
		editor.remove()
		for kind in gates.TYPES:
			editor.settings["gates"].append(gates.cleanGate({"id": "t-" + kind.replace("_", "-"), "name": kind, "type": kind, "severity": "red", "options": {o["key"]: "x" for o in gates.TYPES[kind]["options"] if o.get("required")}}))
			editor.fill()
			editor.select(len(editor.settings["gates"]) - 1)
			self.assertTrue(editor.keep())
			editor.remove()
		editor.select(6)
		editor.readers["severity"] = lambda: "red"
		editor.save()
		self.assertIsNone(w.editor)
		saved = gates.load(self.path)[0]["gates"]
		self.assertEqual((len(saved), saved[6]["severity"]), (len(gates.defaults()["gates"]), "red"))


if __name__ == "__main__":
	os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
	unittest.main(verbosity=2)
