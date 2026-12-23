#!/usr/bin/env python3
# Offline tests for network devices and cloud appliances: simulated devices, a simulated SSH screen, HTTPS and SNMP servers on this computer only.
import base64
import contextlib
import hashlib
import http.server
import io
import json
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import azure
import certificate
import cve_feed
import device_api
import device_shell
import fixes
import gates
import history
import network
import network_gates
import outputs
import platforms
import readiness
import remote
import snmp
import software
import system_access
from common import CantTell

SCENARIOS = ROOT / "tests" / "scenarios"
NETWORK = sorted(path.stem for path in SCENARIOS.glob("*.json") if json.loads(path.read_text(encoding="utf-8"))["platform"] == "network")
# makes the CVE list says nothing about, so their gate cannot pass
NOT_LISTED = {"aruba-aos-pass", "cisco-meraki-pass"}
MACHINE = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/network/providers/Microsoft.Compute/virtualMachines/fw-az01"


def raw(name):
	return json.loads((SCENARIOS / (name + ".json")).read_text(encoding="utf-8"))


def scenario(name):
	return readiness.loadScenario(SCENARIOS / (name + ".json"))


def statuses(system, settings=None):
	return {gate["id"]: gate["status"] for gate in gates.run(settings or gates.defaults(), system, {})["gates"]}


def one(kind, options, severity="red"):
	return gates.cleanSettings({"version": 1, "gates": [{"id": "x", "name": "Test gate", "type": kind, "severity": severity, "options": options}]})


def alone(kind, options, system):
	return gates.run(one(kind, options), system, {})["gates"][0]


class NetworkRuns(unittest.TestCase):
	def testEveryMake(self):
		for name in NETWORK:
			with self.subTest(name):
				system = scenario(name)
				result = gates.run(gates.defaults(), system, {})
				if name in NOT_LISTED:
					self.assertEqual([gate["id"] for gate in result["gates"] if gate["status"] == "red"], ["network-cves"])
				else:
					self.assertEqual(result["passed"], name.endswith("-pass"), name)
		self.assertEqual({raw(name)["kind"] for name in NETWORK}, set(platforms.KINDS))

	def testBlockedSwitch(self):
		found = statuses(scenario("cisco-ios-blocked"))
		self.assertEqual({key for key, status in found.items() if status == "red"}, {"network-cves", "network-clock", "network-logging", "network-access", "network-saved", "network-health", "network-peer"})
		self.assertEqual({key for key, status in found.items() if status == "warning"}, {"network-version", "network-signin"})

	def testEveryFailureSaysWhyAndHow(self):
		for name in NETWORK:
			for gate in gates.run(gates.defaults(), scenario(name), {})["gates"]:
				if gate["status"] in ("red", "warning"):
					self.assertTrue(gate["why"], gate["id"])
					for finding in gate["findings"]:
						self.assertTrue(finding["severity"] == "note" or finding["fix"], (name, gate["id"], finding["text"]))
		self.assertEqual(set(network_gates.WHY) | {"net_command", "net_oid"}, set(network_gates.TYPES))
		for topic in network_gates.DO.values():
			self.assertLessEqual(set(topic), set(platforms.KINDS))

	def testNamesThatWorkLikePasswordsStayHidden(self):
		text = json.dumps(gates.run(gates.defaults(), scenario("cisco-ios-blocked"), {}))
		self.assertNotIn("example-secret", text)

	def testComputersAndDevicesDontMix(self):
		here = {gate["id"] for gate in gates.run(gates.defaults(), readiness.loadScenario(SCENARIOS / "ubuntu-pass.json"), {})["gates"]}
		there = {gate["id"] for gate in gates.run(gates.defaults(), scenario("cisco-ios-pass"), {})["gates"]}
		self.assertFalse(here & there)
		self.assertFalse(any(ident.startswith("cloud") for ident in there))

	def testOlderSettingsGetTheStandardNetworkGates(self):
		old = {"version": 1, "gates": [gate for gate in gates.defaults()["gates"] if gate["type"] not in network_gates.TYPES]}
		self.assertEqual(statuses(scenario("cisco-ios-blocked"), old), statuses(scenario("cisco-ios-blocked")))
		self.assertEqual(len(old["gates"]), len(gates.forSystem(old, readiness.loadScenario(SCENARIOS / "ubuntu-pass.json"))["gates"]))

	def testOwnStepsPerMaker(self):
		info = {"family": "network", "id": "cisco-ios"}
		self.assertEqual(fixes.forThisSystem(["Cisco: a", "Juniper: b", "Windows: c", "d"], info), ["a", "d"])

	def testRecordsAndCertificate(self):
		result = gates.run(gates.defaults(), scenario("cisco-ios-pass"), {})
		back, pdf = history.decode(history.encode(result))
		self.assertEqual((back["system"], back["role"], back["passed"], pdf[:5]), ("core-sw01", "network", True, b"%PDF-"))
		self.assertTrue(certificate.fixList(gates.run(gates.defaults(), scenario("cisco-ios-blocked"), {})).startswith(b"%PDF"))


class NetworkNeverPassesUnchecked(unittest.TestCase):
	def testDevicesThatSayNothingUseful(self):
		class Always(dict):
			def __init__(self, answer):
				super().__init__()
				self.answer = answer

			def get(self, key, otherwise=None):
				return self.answer

			def __contains__(self, key):
				return True

			def __getitem__(self, key):
				return self.answer
		always = {"network-saved": {"cisco-xr", "juniper-junos", "fortinet-fortios", "cisco-meraki"}, "network-peer": {"aruba-aos", "cisco-meraki"}, "network-clock": {"cisco-meraki"}}
		for name in NETWORK:
			data = raw(name)
			if name == "snmp-only" or "azure" in data or not name.endswith("-pass"):
				continue
			for text, answer in (("Hello world\n" * 9, {"results": {}}), ("% Invalid input detected at '^' marker.", {"error": {}})):
				found = statuses(network.SimNetwork(dict(data, commands=Always(text), rest=Always(answer))))
				good = {ident for ident, status in found.items() if status == "pass" and data["kind"] not in always.get(ident, ())}
				# a model that does not know the command for pairs has none
				self.assertLessEqual(good, {"network-peer"} if text.startswith("%") else set(), (name, text[:20]))

	def testHalfAConfigurationIsNoConfiguration(self):
		for name, kept in (("cisco-ios-pass", 12), ("cisco-asa-pass", 10), ("cisco-xr-pass", 9), ("arista-eos-pass", 7)):
			data = raw(name)
			lines = data["commands"]["show running-config"].split("\n")
			data["commands"]["show running-config"] = "\n".join(lines[:kept])
			self.assertEqual(statuses(network.SimNetwork(data))["network-access"], "red", name)

	def testCveList(self):
		data = raw("cisco-ios-pass")
		system = readiness.loadScenario(SCENARIOS / "cisco-ios-pass.json")
		self.assertEqual(alone("net_cves", {}, system)["status"], "pass")
		old = network.SimNetwork(dict(data, cveList=system.cveList(), now="2027-02-01T00:00:00+00:00"))
		self.assertIn("days old", alone("net_cves", {}, old)["summary"])
		with mock.patch.object(cve_feed, "info", return_value={"date": system.now(), "count": 1, "network": False}):
			self.assertIn("before the tool knew network devices", alone("net_cves", {}, system)["summary"])
		self.assertIn("no CVE list", alone("net_cves", {}, network.SimNetwork(dict(data, cveList="/nowhere/cve.db")))["summary"])
		self.assertIn("nothing is known", alone("net_cves", {}, scenario("cisco-meraki-pass"))["summary"])


class Readers(unittest.TestCase):
	"""Answers where the easy reading would be the wrong one."""

	def change(self, name, command, *pairs):
		data = raw(name)
		for old, new in pairs:
			self.assertIn(old, data["commands"][command])
			data["commands"][command] = data["commands"][command].replace(old, new)
		return network.SimNetwork(data)

	def testJuniperGroups(self):
		show = "show configuration | display set"
		telnet = ("set system host-name edge-srx01", "set groups old system services telnet\nset system host-name edge-srx01")
		self.assertFalse(self.change("juniper-junos-pass", show, telnet).topic("access")["telnet"])
		self.assertTrue(self.change("juniper-junos-pass", show, telnet, ("set snmp v3", "set apply-groups [ old new ]\nset snmp v3")).topic("access")["telnet"])
		self.assertEqual(self.change("juniper-junos-pass", show, ("set snmp v3", "deactivate system syslog host 192.0.2.50\nset snmp v3")).topic("logging"), [])

	def testPanoramaPushesSettingsToo(self):
		managed = ("<hostname>fw-pa01</hostname><auth", "<hostname>fw-pa01</hostname><panorama><local-panorama><panorama-server>192.0.2.70</panorama-server></local-panorama></panorama><auth")
		system = self.change("paloalto-panos-pass", "show config running", managed)
		with self.assertRaises(CantTell):
			system.topic("access")
		data = system.data
		data["commands"]["show config pushed-template"] = "<response status='success'><result/></response>"
		self.assertEqual(network.SimNetwork(data).topic("access"), {"telnet": False, "http": False, "snmp": []})
		self.assertIn("Panorama 192.0.2.70", network.SimNetwork(data).topic("logging"))
		data["commands"]["show config pushed-template"] = "<response status='success'><result><template><config><devices><entry name='x'><deviceconfig><system><service><disable-telnet>no</disable-telnet></service></system></deviceconfig></entry></devices></config></template></result></response>"
		self.assertTrue(network.SimNetwork(data).topic("access")["telnet"])

	def testAloneOrLostItsStack(self):
		text = "       my state = 13 -ACTIVE\n     peer state = 1  -DISABLED\n           Mode = Simplex\nRedundancy Mode (Configured)  = sso"
		row = "\n%s%d       %s   0000.0000.000%d     15     V02     %s"
		data = raw("cisco-ios-pass")
		data["commands"]["show redundancy states"] = text
		self.assertEqual(statuses(network.SimNetwork(data))["network-peer"], "red")
		data["commands"]["show switch"] = "Switch/Stack Mac Address : 0000.0000.0001" + row % ("*", 1, "Active", 1, "Ready")
		self.assertEqual(statuses(network.SimNetwork(data))["network-peer"], "pass")
		data["commands"]["show switch"] += row % (" ", 2, "Member", 2, "Removed")
		self.assertEqual(statuses(network.SimNetwork(data))["network-peer"], "red")

	def testArubaAnswersToPublicByItself(self):
		show = "show running-config"
		self.assertEqual(self.change("aruba-cx-pass", show, ("ssh server vrf mgmt", "ssh server vrf mgmt\nsnmp-server vrf mgmt")).topic("access")["snmp"], ["public"])
		self.assertEqual(self.change("aruba-cx-pass", show, ("ssh server vrf mgmt", "snmp-server vrf mgmt\nsnmp-server snmpv3-only")).topic("access")["snmp"], [])


class NetworkGateSettings(unittest.TestCase):
	def testVersions(self):
		system = scenario("cisco-ios-pass")
		for lines, status in ((["cisco-ios 17.9.5"], "pass"), (["cisco-ios 17.9.6"], "red"), (["cisco-ios 17.6.1", "cisco-ios 17.12.4"], "red"), (["cisco-ios 17.9.4a", "cisco-ios 17.12.4"], "pass"), (["cisco-ios 16.12.1"], "pass"), (["juniper-junos 21.4"], "red"), (["cisco-ios"], "red"), ([], "red")):
			self.assertEqual(alone("net_version", {"minVersions": lines}, system)["status"], status, lines)

	def testLeavingOut(self):
		found = alone("net_cves", {"skipOn": ["cisco-meraki"]}, scenario("cisco-meraki-pass"))
		self.assertEqual((found["status"], found["summary"]), ("na", "Left out for Cisco Meraki in the settings."))
		self.assertEqual(alone("net_command", {"command": "show clock", "mustContain": ["UTC"], "onlyOn": ["cisco-iso"]}, scenario("cisco-ios-pass"))["status"], "red")
		self.assertEqual(alone("net_command", {"command": "show clock", "mustContain": ["UTC"], "onlyOn": ["cisco-nxos"]}, scenario("cisco-ios-pass"))["status"], "na")

	def testOwnCommandsOnlyLook(self):
		system = scenario("cisco-ios-pass")
		self.assertEqual(alone("net_command", {"command": "show clock", "mustContain": ["utc"], "mustNotContain": ["EST"]}, system)["status"], "pass")
		self.assertEqual(alone("net_command", {"command": "show clock", "mustContain": ["EST"]}, system)["status"], "red")
		self.assertEqual(alone("net_command", {"command": "show clock"}, system)["status"], "red")
		for command in ("reload", "configure terminal", "show clock | redirect flash:x", "show clock > x", "show clock\nreload", "show clock ; reload", "get system status && reboot", "delete flash:x", "show tech file x", "show clock\r\nreload", "show `x`", "clear log"):
			self.assertFalse(device_shell.onlyLooks(command), command)
		for command in ("show ip ssh", "get system status", "display version", "show interfaces Gi1/0/1"):
			self.assertTrue(device_shell.onlyLooks(command), command)

	def testEveryBuiltInCommandOnlyLooks(self):
		asked = set()
		for name in NETWORK:
			system = scenario(name)
			for line in system.lines.values():
				if "cli" in line:
					for topic in platforms.KINDS[system.kind]["cli"].values():
						with contextlib.suppress(CantTell):
							topic(line["cli"])
					asked |= set(line["cli"].known)
		self.assertGreater(len(asked), 60)
		for command in asked:
			self.assertRegex(command, r"^(?:show |get |admin show |diagnose sys ntp status$|execute sensor list$|check pending-changes$)")

	def testPortsAndValues(self):
		system = scenario("cisco-ios-pass")
		self.assertEqual(alone("net_ports", {"ports": ["GigabitEthernet1/0/1", "Gi1/0/2"]}, system)["status"], "pass")
		self.assertIn("no port called Gi9", alone("net_ports", {"ports": ["Gi9/0/1"]}, system)["summary"])
		self.assertIn("is down", alone("net_ports", {"ports": ["Gi1/0/2"]}, scenario("cisco-ios-blocked"))["summary"])
		self.assertEqual(alone("net_ports", {}, system)["status"], "red")
		switch = scenario("snmp-only")
		self.assertEqual(alone("net_ports", {"ports": ["port1"]}, switch)["status"], "pass")
		for compare, expected, status in (("equal to", "printer-SW01", "pass"), ("containing", "sw", "pass"), ("at least", "3", "red"), ("equal to", "x", "red")):
			self.assertEqual(alone("net_oid", {"oid": ".1.3.6.1.2.1.1.5.0", "compare": compare, "expected": expected}, switch)["status"], status)
		self.assertEqual(alone("net_oid", {"oid": "1.3.6.1.2.1.2.2.1.8.2", "compare": "at most", "expected": "2"}, switch)["status"], "pass")
		self.assertEqual(alone("net_oid", {"oid": "1.3.9", "expected": "2"}, switch)["status"], "red")
		self.assertEqual(alone("net_oid", {"oid": "1.3.9", "expected": "2"}, system)["status"], "red")

	def testLogServersByName(self):
		system = scenario("juniper-junos-pass")
		self.assertEqual(alone("net_logging", {"servers": ["192.0.2.50"]}, system)["status"], "pass")
		self.assertIn("192.0.2.51", alone("net_logging", {"servers": ["192.0.2.50", "192.0.2.51"]}, system)["summary"])

	def testNetworkQuestion(self):
		settings = gates.cleanSettings({"version": 1, "gates": [{"id": "q", "name": "Rack", "type": "question", "severity": "red", "platform": "network", "options": {"question": "Is the rack locked?"}}, dict(one("net_clock", {})["gates"][0])]})
		self.assertEqual([gate["status"] for gate in gates.run(settings, scenario("cisco-ios-pass"), {"q": {"answer": "yes"}})["gates"]], ["pass", "pass"])
		self.assertEqual(gates.run(settings, readiness.loadScenario(SCENARIOS / "ubuntu-pass.json"), {})["gates"], [])
		with self.assertRaises(gates.SettingsError):
			gates.cleanSettings({"version": 1, "gates": [{"id": "q", "name": "x", "type": "port", "severity": "red", "platform": "network"}]})


class NetworkCves(unittest.TestCase):
	def testVersionsTheWayTheListWritesThem(self):
		self.assertEqual(platforms.listed("21.4R3-S5.4", "Junos OS"), "21.4R3-S5")
		self.assertEqual(platforms.listed("22.3R1-EVO", "Junos OS Evolved"), "22.3R1")
		self.assertLess(software.compare("10.2.11-h1", "10.2.11-h3"), 0)
		self.assertGreater(software.compare("17.9.4a", "17.9.4"), 0)
		self.assertEqual(software.compare("9.16(4)57", "9.16.4.57"), 0)

	def testMatches(self):
		path = scenario("cisco-ios-pass").cveList()
		def hits(name, version, model=""):
			return tuple(sorted(cve[-1] for cve in part) for part in software.scanNetwork(path, name, version, model))
		self.assertEqual(hits("Cisco IOS XE", "17.6.3", "C9300-48P"), (["1"], ["2"]))
		self.assertEqual(hits("Cisco IOS XE", "17.6.3", "C9800-40-K9"), (["1", "2"], []))
		self.assertEqual(hits("Palo Alto PAN-OS", "10.2.11-h1"), (["6"], []))
		self.assertEqual(hits("Palo Alto PAN-OS", "10.2.11"), (["6"], []))
		self.assertEqual(hits("Palo Alto PAN-OS", "10.2.11-h2"), ([], []))
		self.assertEqual(hits("Junos OS", "21.4R3-S4"), (["4"], []))
		self.assertEqual(hits("Junos OS", "21.4R3-S5"), ([], []))
		self.assertEqual(hits("Check Point Gaia", "R81.20"), ([], ["8"]))
		self.assertEqual(hits("F5 BIG-IP", "17.1.1"), (["9"], []))
		self.assertIsNone(software.scanNetwork(path, "Aruba AOS-S", "16.11", ""))

	def testAccepted(self):
		found = alone("net_cves", {"accepted": ["CVE-2025-90001 change planned", "CVE-2025-90002 other model"]}, scenario("cisco-ios-blocked"))
		self.assertEqual(found["status"], "warning")
		self.assertIn("change planned", json.dumps(found))

	def testAnOlderListIsMadeAnewOnlyForNetworkDevices(self):
		with tempfile.TemporaryDirectory() as folder:
			path = Path(folder) / "cve.db"
			system = scenario("cisco-ios-pass")
			shutil.copyfile(system.cveList(), path)
			import sqlite3
			with contextlib.closing(sqlite3.connect(path)) as db:
				db.execute("delete from meta where key='network'")
				db.commit()
			self.assertFalse(cve_feed.info(path)["network"])
			for wanted, first in ((False, "modified"), (True, "2002")):
				names = []
				def stop(name, place):
					names.append(name)
					raise cve_feed.FeedError("enough")
				with mock.patch.object(cve_feed, "fetchFeed", stop), self.assertRaises(cve_feed.FeedError):
					cve_feed.update(path, lambda text: None, now=system.now(), network=wanted)
				self.assertEqual(names, [first])


class Screens(unittest.TestCase):
	"""The command line of a device over ssh, played by fake_device.py."""

	def connect(self, name, prompt, plain):
		args = [sys.executable, str(ROOT / "tests" / "fake_device.py"), str(SCENARIOS / (name + ".json")), prompt, plain]

		def channel(program, host, port, user, command, ready, window, kind):
			terminal = kind(args)
			terminal.begin(ready, 20)
			return terminal
		with mock.patch.object(remote, "sshProgram", return_value="ssh"), mock.patch.object(remote, "sshChannel", channel):
			system = network.open(network.cleanEntry(name, {"host": "192.0.2.10", "via": "ssh"}), network.Secrets())
		self.addCleanup(system.close)
		return system

	def testFindsOutWhatItIsAndReadsEveryPage(self):
		for name, prompt, plain in (("cisco-ios-pass", "core-sw01#", "terminal length 0"), ("juniper-junos-pass", "admin@edge-srx01> ", "set cli screen-length 0"), ("fortinet-fortios-pass", "fw-fg01 # ", "pages cannot be turned off here")):
			with self.subTest(name):
				system = self.connect(name, prompt, plain)
				self.assertEqual(system.kind, raw(name)["kind"])
				for command, text in raw(name)["commands"].items():
					self.assertEqual(system.lines["ssh"]["cli"].run(command, 20).strip("\n"), "\n".join(line.rstrip() for line in text.split("\n")).strip("\n"), command)

	def testLostConnection(self):
		system = self.connect("cisco-ios-pass", "core-sw01#", "terminal length 0")
		with self.assertRaises(system_access.ConnectionLost):
			system.lines["ssh"]["cli"]("drop")

	def testRunStopsWhenTheConnectionIsGone(self):
		system = self.connect("cisco-ios-pass", "core-sw01#", "terminal length 0")
		system.lines["ssh"]["terminal"].process.kill()
		with mock.patch.object(network.NetworkSystem, "connect"), mock.patch.object(gates, "mayDownload", False), self.assertRaises(system_access.ConnectionLost):
			gates.run(gates.defaults(), system, {})


class DeviceApis(unittest.TestCase):
	"""The vendor APIs against an HTTPS server on this computer that signs its own certificate, like most devices do."""

	@classmethod
	def setUpClass(cls):
		program = shutil.which("openssl")
		if program is None:
			raise unittest.SkipTest("needs openssl to make a certificate")
		cls.folder = tempfile.TemporaryDirectory()
		cls.addClassCleanup(cls.folder.cleanup)
		key, cert = (str(Path(cls.folder.name) / name) for name in ("key.pem", "cert.pem"))
		subprocess.run([program, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"], check=True, capture_output=True)
		cls.cert = cert
		cls.fingerprint = hashlib.sha256(ssl.PEM_cert_to_DER_cert(Path(cert).read_text(encoding="ascii"))).hexdigest()
		cls.seen = []

		class Device(http.server.BaseHTTPRequestHandler):
			def answer(self):
				body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
				cls.seen.append((self.command, self.path, dict(self.headers), body))
				status, reply = cls.reply(self.command, self.path, self.headers, body)
				data = reply.encode("utf-8") if isinstance(reply, str) else json.dumps(reply).encode("utf-8")
				self.send_response(status)
				self.send_header("Content-Length", str(len(data)))
				self.end_headers()
				self.wfile.write(data)
			do_GET = do_POST = answer

			def log_message(self, *args):
				pass

		class Server(http.server.ThreadingHTTPServer):
			def handle_error(self, request, address):
				"""A client that refuses the certificate is what some of the tests are about."""
		cls.server = Server(("127.0.0.1", 0), Device)
		context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
		context.load_cert_chain(cert, key)
		cls.server.socket = context.wrap_socket(cls.server.socket, server_side=True)
		threading.Thread(target=cls.server.serve_forever, daemon=True).start()
		cls.addClassCleanup(lambda: (cls.server.shutdown(), cls.server.server_close()))

	def setUp(self):
		self.seen.clear()

	def open(self, kind, reply, secret="example-key", **more):
		type(self).reply = staticmethod(reply)
		entry = network.cleanEntry("device", dict({"host": "localhost", "kind": kind, "via": "api", "api_port": str(self.server.server_port), "fingerprint": self.fingerprint}, **more))
		with mock.patch.dict("os.environ", {"READINESS_SECRET": secret}):
			system = network.open(entry, network.Secrets())
		self.addCleanup(system.close)
		return system

	def testUnknownCertificateGetsNothing(self):
		with self.assertRaises(device_api.UnknownCertificate) as caught:
			self.open("fortinet-fortios", lambda *args: (200, {}), fingerprint="")
		self.assertEqual(caught.exception.fingerprint, self.fingerprint)
		with self.assertRaises(remote.ConnectError) as caught:
			self.open("fortinet-fortios", lambda *args: (200, {}), fingerprint="0" * 64)
		self.assertIn("another certificate", str(caught.exception))
		self.assertEqual(self.seen, [])

	def testCertificateFile(self):
		rest = raw("fortinet-fortios-api-pass")["rest"]
		self.open("fortinet-fortios", lambda method, path, headers, body: (200, rest[path.removeprefix("/api/v2/")]), fingerprint="", ca=self.cert)
		self.assertEqual(self.seen[0][2]["Authorization"], "Bearer example-key")

	def testRefusedSignIn(self):
		for kind, more in (("fortinet-fortios", {}), ("f5-bigip", {"user": "me"}), ("arista-eos", {"user": "me"}), ("paloalto-panos", {})):
			with self.assertRaises(remote.ConnectError) as caught:
				self.open(kind, lambda *args: (401, "no"), **more)
			self.assertIn("did not accept the sign-in", str(caught.exception))
			self.assertNotIn("example-key", str(caught.exception))

	def check(self, name, system):
		data = raw(name)
		expected = {ident: status for ident, status in statuses(scenario(name)).items() if ident != "network-cves"}
		settings = gates.defaults()
		settings["gates"] = [gate for gate in settings["gates"] if gate["type"] != "net_cves"]
		with mock.patch.object(network.NetworkSystem, "connect"):
			found = statuses(system, settings)
		self.assertEqual(found, expected)
		self.assertEqual(system.kind, data["kind"])

	def testFortinet(self):
		rest = raw("fortinet-fortios-api-pass")["rest"]
		self.check("fortinet-fortios-api-pass", self.open("fortinet-fortios", lambda method, path, headers, body: (200, rest[path.removeprefix("/api/v2/")])))
		self.assertEqual({row[0] for row in self.seen}, {"GET"})

	def testF5(self):
		rest = raw("f5-bigip-pass")["rest"]

		def reply(method, path, headers, body):
			if path.endswith("/login"):
				return 200, {"token": {"token": "example-token"}}
			return (200, rest[path.removeprefix("/mgmt/tm/")]) if headers["X-F5-Auth-Token"] == "example-token" else (401, {})
		self.check("f5-bigip-pass", self.open("f5-bigip", reply, user="me"))
		self.assertEqual({path for method, path, *_ in self.seen if method == "POST"}, {"/mgmt/shared/authn/login", "/mgmt/tm/util/bash"})

	def testArista(self):
		commands = raw("arista-eos-pass")["commands"]

		def reply(method, path, headers, body):
			enable, command = json.loads(body)["params"]["cmds"]
			self.assertEqual((path, enable), ("/command-api", "enable"))
			return 200, {"jsonrpc": "2.0", "result": [{"output": ""}, {"output": commands[command]}]} if command in commands else {"error": {"code": 1002, "message": "invalid command"}}
		self.check("arista-eos-pass", self.open("arista-eos", reply, user="me"))
		self.assertEqual(base64.b64decode(self.seen[0][2]["Authorization"].split()[1]), b"me:example-key")

	def testNexus(self):
		commands = raw("cisco-nxos-pass")["commands"]

		def reply(method, path, headers, body):
			command = json.loads(body)["ins_api"]["input"]
			return 200, {"ins_api": {"outputs": {"output": {"code": "200", "body": commands[command]} if command in commands else {"code": "400", "msg": "Input CLI command error"}}}}
		self.check("cisco-nxos-pass", self.open("cisco-nxos", reply, user="me"))

	def testPaloAlto(self):
		commands = {device_api.panCommand(command): text for command, text in raw("paloalto-panos-pass")["commands"].items()}

		def reply(method, path, headers, body):
			fields = {key: values[0] for key, values in parse_qs(body.decode("ascii")).items()}
			if fields["type"] == "keygen":
				return 200, "<response status='success'><result><key>made-key</key></result></response>"
			return (200, commands[fields["cmd"]]) if headers["X-PAN-KEY"] == "made-key" else (403, "")
		self.check("paloalto-panos-pass", self.open("paloalto-panos", reply, user="me"))
		self.assertNotIn("example-key", " ".join(path for _, path, *_ in self.seen))
		self.assertEqual(device_api.panCommand("show system info"), "<show><system><info></info></system></show>")

	def testMeraki(self):
		rest = {path.replace("{serial}", "Q2XX-XXXX-0001"): answer for path, answer in raw("cisco-meraki-pass")["rest"].items()}

		def reply(request, limit=0):
			self.assertTrue(request.full_url.startswith(device_api.MERAKI))
			return 200, json.dumps(rest[request.full_url.removeprefix(device_api.MERAKI)]).encode("utf-8")
		with mock.patch.object(device_api, "webAnswer", reply):
			self.check("cisco-meraki-pass", self.open("cisco-meraki", None, host="Q2XX-XXXX-0001"))


class Agent:
	"""A small SNMP v2c agent on this computer."""

	def __init__(self, values, community):
		self.values = {oid: value.encode("utf-8") if isinstance(value, str) else value for oid, value in values.items()}
		self.community = community.encode("utf-8")
		self.link = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
		self.link.bind(("127.0.0.1", 0))
		self.port = self.link.getsockname()[1]
		threading.Thread(target=self.serve, daemon=True).start()

	def serve(self):
		order = sorted(self.values, key=lambda oid: tuple(map(int, oid.split("."))))
		while True:
			try:
				data, sender = self.link.recvfrom(65535)
			except OSError:
				return
			version, community, (kind, body) = snmp.unpackAll(snmp.unpack(data)[1])
			if community[1] != self.community:
				continue
			number, _, most, rows = snmp.unpackAll(body)
			asked = [snmp.oidText(snmp.unpackAll(row)[0][1]) for _, row in snmp.unpackAll(rows[1])]
			found = []
			for oid in asked:
				if kind == snmp.GET:
					found.append((oid, self.values.get(oid)))
				else:
					later = [name for name in order if tuple(map(int, name.split("."))) > tuple(map(int, oid.split(".")))][:snmp.value(*most)]
					found += [(name, self.values[name]) for name in later] or [(oid, None)]
			pack = lambda value: snmp.pack(snmp.OCTETS, value) if isinstance(value, bytes) else snmp.pack(0x80, b"") if value is None else snmp.packInteger(value)
			answer = b"".join(snmp.pack(snmp.SEQUENCE, snmp.packOid(oid) + pack(value)) for oid, value in found)
			pdu = snmp.pack(snmp.RESPONSE, snmp.pack(*number) + snmp.packInteger(0) + snmp.packInteger(0) + snmp.pack(snmp.SEQUENCE, answer))
			self.link.sendto(snmp.pack(snmp.SEQUENCE, snmp.packInteger(1) + snmp.pack(*community) + pdu), sender)


class Snmp(unittest.TestCase):
	def testAgent(self):
		agent = Agent(raw("snmp-only")["snmp"], "example")
		self.addCleanup(agent.link.close)
		entry = network.cleanEntry("device", {"host": "127.0.0.1", "via": "snmp", "snmp_port": str(agent.port)})
		with mock.patch.dict("os.environ", {"READINESS_COMMUNITY": "example"}):
			system = network.open(entry, network.Secrets())
		self.addCleanup(system.close)
		self.assertEqual((system.kind, system.topic("identity")["version"], system.topic("ports")), ("other", "2.4.17", {"port1": True, "port2": False}))
		self.assertEqual(system.snmpValue("1.3.6.1.2.1.1.5.0"), "printer-sw01")
		client = snmp.Client("127.0.0.1", agent.port, {"community": "wrong"}, timeout=0.2, tries=1)
		self.addCleanup(client.close)
		with self.assertRaises(snmp.SnmpError) as caught:
			client.get("1.3.6.1.2.1.1.5.0")
		self.assertNotIn("\"wrong\"", str(caught.exception))

	def testPublishedNumbers(self):
		# FIPS 197, appendix C.1
		self.assertEqual(snmp.encryptBlock(snmp.roundKeys(bytes(range(16))), bytes.fromhex("00112233445566778899aabbccddeeff")).hex(), "69c4e0d86a7b0430d8cdb78070b4c55a")
		# NIST SP 800-38A, F.3.13
		key, start, plain = (bytes.fromhex(text) for text in ("2b7e151628aed2a6abf7158809cf4f3c", "000102030405060708090a0b0c0d0e0f", "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"))
		sealed = snmp.aesCfb(key, start, plain)
		self.assertEqual(sealed.hex(), "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b")
		self.assertEqual(snmp.aesCfb(key, start, sealed, True), plain)
		# RFC 3414, A.3.2
		self.assertEqual(snmp.localKey("sha1", "maplesyrup", bytes.fromhex("000000000000000000000002")).hex(), "6695febc9288e36282235fc7151f128497b38f3f")

	def testBrokenAnswers(self):
		for data in (b"", b"\x30", b"\x30\x84\xff\xff\xff\xff", b"\x30\x05\x02\x01", b"\x30\x88" + b"\xff" * 8):
			with self.assertRaises(snmp.SnmpError):
				snmp.unpack(data)


class DeviceList(unittest.TestCase):
	def read(self, text):
		with tempfile.TemporaryDirectory() as folder:
			path = Path(folder) / "devices.ini"
			path.write_text(text, encoding="utf-8")
			return network.loadList(path)

	def testExample(self):
		found = network.loadList(ROOT / "devices.example.ini")
		self.assertEqual([entry["name"] for entry in found], ["core-sw01", "dc-sw01", "fw-pa01", "access-sw07", "office-ms01", "fw-az01", "hub-firewall"])
		self.assertEqual((found[0]["user"], found[2]["user"], found[3]["via"], found[3]["snmp_version"]), ("readiness", "", ["ssh", "snmp"], "3"))

	def testAStrangeAnswerIsOneDeviceNotTheWholeRun(self):
		for trouble in (CantTell("No."), system_access.ConnectionLost("Gone."), KeyError("ins_api"), TypeError("list")):
			with mock.patch.object(network.NetworkSystem, "openSsh", side_effect=trouble), self.assertRaises(remote.ConnectError):
				network.open(network.cleanEntry("sw", {"host": "192.0.2.9", "kind": "cisco-ios"}), network.Secrets())

	def testMistakesStopTheRun(self):
		for text, words in (
			("", "no devices"), ("[a]\nkind = auto", "host is missing"), ("[a]\nhost = x\nkind = cisco", "kind has to be"), ("[a]\nhost = x\npassword = y", "no setting called password"), ("[a]\nhost = x\nvia = telnet", "cannot be reached"),
			("[a]\nhost = x\nkind = f5-bigip\nvia = ssh", "cannot be reached"), ("[a]\nhost = -oProxyCommand=x", ""), ("[a]\nhost = x\nfingerprint = 12", "64 digits"), ("[a]\nazure = /subscriptions/x", "resource ID"), ("[a]\nhost = x\n[a]\nhost = y", "already exists"),
			("[a]\nhost = x\nvia = snmp\nsnmp_version = 3", "needs snmp_user"), ("[a]\nhost = x\nport = 99999", "65535"), ("[a]\nhost = x\nsnmp_auth = md5", "snmp_auth"),
		):
			with self.assertRaises(remote.ConnectError, msg=text) as caught:
				self.read(text)
			self.assertIn(words, str(caught.exception))

	def testSecretsComeFromTheEnvironmentOrAPerson(self):
		asked = []
		secrets = network.Secrets(lambda text: asked.append(text) or "typed")
		with mock.patch.dict("os.environ", {"A_SECRET": "given"}):
			self.assertEqual(secrets.get("A_SECRET", "The key"), "given")
		self.assertEqual([secrets.get("NOT_SET", "The key"), secrets.get("NOT_SET", "The key"), len(asked)], ["typed", "typed", 1])
		with self.assertRaises(remote.ConnectError):
			network.Secrets().get("NOT_SET", "The key")

	def testCommandLine(self):
		with tempfile.TemporaryDirectory() as folder:
			path, out = Path(folder) / "devices.ini", Path(folder) / "all.json"
			path.write_text("[cisco-ios-pass]\nhost = a\n[cisco-ios-blocked]\nhost = b\n[gone]\nhost = c\n", encoding="utf-8")

			def fake(entry, secrets, window=False):
				if entry["name"] == "gone":
					raise remote.ConnectError("gone does not answer over SSH.")
				return scenario(entry["name"])
			for more, code in (([], 2), (["--device", "cisco-ios-pass"], 0), (["--device", "cisco-ios-blocked"], 1), (["--device", "nobody"], 2)):
				printed = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
				args = ["readiness", "--devices", str(path), "--no-save", "--json", str(out), "--force"] + more
				with mock.patch.object(network, "open", fake), mock.patch.object(sys, "argv", args), contextlib.redirect_stdout(printed), contextlib.redirect_stderr(io.TextIOWrapper(io.BytesIO(), encoding="utf-8")), mock.patch.object(sys, "stdin", io.StringIO()):
					self.assertEqual(readiness.main(), code, more)
				if not more:
					printed.flush()
					self.assertIn("1 passed, 1 blocked, 1 could not be checked", printed.buffer.getvalue().decode("utf-8"))
					found = json.loads(out.read_text(encoding="utf-8"))
					self.assertEqual((len(found["results"]), found["unreached"][0]["system"]), (2, "gone"))


class Azure(unittest.TestCase):
	def testStates(self):
		found = statuses(scenario("azure-paloalto-blocked"))
		self.assertEqual({ident: status for ident, status in found.items() if status != "na"}, {"cloud-state": "red", "cloud-exposure": "red", "cloud-forwarding": "red", "cloud-redundancy": "warning"})
		self.assertEqual({ident for ident, status in statuses(scenario("azure-firewall-blocked")).items() if status == "red"}, {"cloud-logging", "cloud-protection"})

	def testOnlyFromAzureIsSaid(self):
		data = raw("azure-paloalto-pass")
		data["entry"] = {"azure": MACHINE}
		found = alone("cloud_state", {}, network.SimNetwork(data))
		self.assertEqual(found["status"], "warning")
		self.assertIn("Only Azure was asked", found["summary"])

	def rule(self, access, priority, source, port="22", target="*", **more):
		return {"name": "%s-%d" % (access, priority), "properties": dict({"direction": "Inbound", "access": access, "priority": priority, "protocol": "Tcp", "sourceAddressPrefix": source, "destinationAddressPrefix": target, "destinationPortRange": port}, **more)}

	def testWhoGetsIn(self):
		def open(*rules):
			return azure.letsIn({"properties": {"securityRules": list(rules)}}, 22, "10.0.0.4")[0]
		r = self.rule
		for source in ("*", "Internet", "0.0.0.0/0", "0.0.0.0/1", "::/0", "AzureCloud", "AzureCloud.WestEurope"):
			self.assertTrue(open(r("Allow", 100, source)), source)
		for source in ("198.51.100.0/24", "10.0.0.0/8", "VirtualNetwork", "AzureLoadBalancer"):
			self.assertFalse(open(r("Allow", 100, source)), source)
		self.assertFalse(open())
		self.assertFalse(open(r("Allow", 200, "*"), r("Deny", 100, "*")))
		self.assertTrue(open(r("Allow", 100, "*"), r("Deny", 200, "*")))
		# a deny for some people or for another target does not close the door
		self.assertTrue(open(r("Allow", 200, "*"), r("Deny", 100, "198.51.100.0/24")))
		self.assertTrue(open(r("Allow", 200, "*"), r("Deny", 100, "*", target="10.0.0.9")))
		self.assertFalse(open(r("Allow", 100, "*", target="10.0.0.9")))
		self.assertTrue(open(r("Allow", 100, "*", port="20-25")))
		self.assertFalse(open(r("Allow", 100, "*", port="443")))
		self.assertFalse(open(r("Allow", 100, "*", protocol="Udp")))
		self.assertTrue(open(r("Allow", 100, None, sourceAddressPrefixes=["198.51.100.1", "Internet"], destinationPortRange=None, destinationPortRanges=["22", "443"])))
		self.assertTrue(open(r("Allow", 100, "*", target=None, destinationApplicationSecurityGroups=[{"id": "x"}])))

	def appliance(self, change):
		data = raw("azure-paloalto-pass")["azure"]
		change(data)
		return azure.Appliance(azure.Simulated(data), MACHINE)

	def testBothRuleSetsAndNoRulesAtAll(self):
		network_ = MACHINE.split("/providers/")[0] + "/providers/Microsoft.Network/"
		card, public, subnet = network_ + "networkInterfaces/fw-az01-mgmt", network_ + "publicIPAddresses/fw-az01-ip", network_ + "virtualNetworks/hub/subnets/a"
		wide = {"properties": {"securityRules": [self.rule("Allow", 100, "*")]}}

		def noRules(sku):
			def change(data):
				del data[card]["properties"]["networkSecurityGroup"]
				data[public]["sku"]["name"] = sku
			return change
		self.assertEqual(self.appliance(noRules("Standard")).exposed([22], set()), ([], []))
		self.assertEqual(len(self.appliance(noRules("Basic")).exposed([22], set())[0]), 1)

		def subnetOnlyLetsAdminsIn(data):
			data[subnet]["properties"]["networkSecurityGroup"] = {"id": network_ + "networkSecurityGroups/mgmt"}
			data[card]["properties"]["networkSecurityGroup"] = {"id": network_ + "networkSecurityGroups/wide"}
			data[network_ + "networkSecurityGroups/wide"] = wide
		self.assertEqual(self.appliance(subnetOnlyLetsAdminsIn).exposed([22], set())[0], [])

		def throughBalancer(data):
			noRules("Standard")(data)
			del data[card]["properties"]["ipConfigurations"][0]["properties"]["publicIPAddress"]
			balancer = network_ + "loadBalancers/front"
			data[card]["properties"]["ipConfigurations"][0]["properties"]["loadBalancerInboundNatRules"] = [{"id": balancer + "/inboundNatRules/ssh"}]
			data[card]["properties"]["networkSecurityGroup"] = {"id": network_ + "networkSecurityGroups/wide"}
			data[network_ + "networkSecurityGroups/wide"] = wide
			data[balancer] = {"name": "front", "sku": {"name": "Standard"}, "properties": {"frontendIPConfigurations": [{"id": balancer + "/f", "properties": {"publicIPAddress": {"id": "x"}}}], "inboundNatRules": [{"id": balancer + "/inboundNatRules/ssh", "properties": {"protocol": "Tcp", "frontendPort": 50022, "backendPort": 22, "frontendIPConfiguration": {"id": balancer + "/f"}}}]}}
		found = self.appliance(throughBalancer).exposed([22, 443], set())[0]
		self.assertEqual(len(found), 1)
		self.assertIn("Port 50022 on load balancer front", found[0])
		self.assertEqual(self.appliance(throughBalancer).exposed([22], {"fw-az01-mgmt"}), ([], ["fw-az01-mgmt"]))

	def testMissingRightsFail(self):
		data = raw("azure-paloalto-pass")
		data["azure"] = {path: answer for path, answer in data["azure"].items() if "networkSecurityGroups" not in path}
		self.assertEqual(statuses(network.SimNetwork(data))["cloud-exposure"], "red")

	def testFindingThem(self):
		found, trouble = azure.discover(azure.Simulated(raw("azure-paloalto-pass")["azure"]))
		self.assertEqual((len(found), trouble), (5, []))
		with tempfile.TemporaryDirectory() as folder:
			path = Path(folder) / "azure.ini"
			path.write_text(azure.asList(found + found[:1]), encoding="utf-8")
			entries = network.loadList(path)
		self.assertEqual([entry["name"] for entry in entries], ["fw-az01", "fw-az02", "hub-fw", "web", "hub-vpn", "fw-az01 (network)"])
		self.assertEqual((entries[0]["kind"], entries[0]["host"]), ("paloalto-panos", ""))

	def testTheTokenOnlyGoesToAzure(self):
		pages = {"https://management.azure.com/subscriptions?api-version=2022-12-01": {"value": [1], "nextLink": "https://management.azure.com/next"}, "https://management.azure.com/next": {"value": [2], "nextLink": "https://example.com/more"}}
		asked = []

		def reply(request, limit=0):
			if request.full_url.startswith("https://login.microsoftonline.com/"):
				return 200, b'{"access_token": "example-token", "expires_in": 3600}'
			asked.append(request.full_url)
			return 200, json.dumps(pages[request.full_url]).encode("utf-8")
		with mock.patch.dict("os.environ", {"AZURE_TENANT_ID": "example.com", "AZURE_CLIENT_ID": "x", "AZURE_CLIENT_SECRET": "y", "AZURE_CLOUD": "public"}), mock.patch.object(device_api, "webAnswer", reply):
			client = azure.Client()
			with self.assertRaises(CantTell):
				client.all("/subscriptions")
			self.assertEqual(asked, list(pages))
			pages["https://management.azure.com/next"].pop("nextLink")
			self.assertEqual(client.all("/subscriptions"), [1, 2])

	def testAFixShowsRightAway(self):
		data = raw("azure-paloalto-pass")
		client = azure.Simulated(data["azure"])
		client.known = {"old": "answer"}
		secrets = types.SimpleNamespace(azure=client)
		system = network.open(network.cleanEntry("fw", {"azure": data["entry"]["azure"]}), secrets)
		self.assertEqual(client.known, {"old": "answer"})
		system.connect()
		self.assertEqual(client.known, {})
		with self.assertRaises(CantTell):
			azure.Client.get(types.SimpleNamespace(), ".example.com/x")

	def testNoSignIn(self):
		with mock.patch.dict("os.environ", {"AZURE_CLIENT_SECRET": ""}), mock.patch.object(shutil, "which", return_value=None), self.assertRaises(remote.ConnectError) as caught:
			azure.Client()
		self.assertIn("az login", str(caught.exception))


class NetworkWindow(unittest.TestCase):
	def setUp(self):
		try:
			import tkinter
			self.root = tkinter.Tk()
		except Exception as error:
			self.skipTest("no window here: %s" % error)
		import window
		self.errors = []
		self.root.report_callback_exception = lambda kind, error, trace: self.errors.append(error)
		self.folder = tempfile.TemporaryDirectory()
		patch = mock.patch.object(history, "folders", return_value=(Path(self.folder.name) / "history", Path(self.folder.name) / "other"))
		patch.start()
		self.addCleanup(patch.stop)
		self.window = window.Window(self.root, types.SimpleNamespace(config=str(Path(self.folder.name) / "gates.json"), ini=outputs.load(ROOT / "tests" / "settings.ini"), remote=None, user=""), system_access.RealSystem())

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

	def testDeviceForm(self):
		w = self.window
		w.askSystem()
		box, fields, go = w.form
		for label in fields["kind"]["values"]:
			fields["kind"].set(label)
			fields["kind"].event_generate("<<ComboboxSelected>>")
			self.root.update()
		fields["kind"].set("Cisco IOS or IOS XE")
		fields["kind"].event_generate("<<ComboboxSelected>>")
		self.root.update()
		self.assertEqual(fields["way"].get(), "SSH")
		fields["host"].insert(0, "core-sw01")
		asked = []

		def connect(entry, secrets, window):
			asked.append((entry["host"], entry["kind"], secrets.get("NOT_SET_HERE", "The key")))
			return scenario("cisco-ios-pass")
		with mock.patch.object(network, "open", connect), mock.patch("tkinter.simpledialog.askstring", return_value="typed"):
			go()
			self.finish()
		self.assertEqual(asked, [("core-sw01", "cisco-ios", "typed")])
		w.runChecks()
		self.finish()
		self.assertTrue(w.result["passed"])
		self.assertEqual(len(w.result["gates"]), 9)

	def testAskingAboutACertificate(self):
		w, tries = self.window, []

		def connect(entry, secrets, window):
			tries.append(entry["fingerprint"])
			if not entry["fingerprint"]:
				raise device_api.UnknownCertificate(entry["host"], "ab" * 32)
			return scenario("paloalto-panos-pass")
		entry = network.cleanEntry("fw", {"host": "192.0.2.1", "kind": "paloalto-panos"})
		for answer, expected in ((False, [""]), (True, ["", "", "ab" * 32])):
			with mock.patch.object(network, "open", connect), mock.patch("tkinter.messagebox.askyesno", return_value=answer):
				w.connectDevice(entry)
				self.finish()
				self.finish()
			self.assertEqual(tries, expected)
