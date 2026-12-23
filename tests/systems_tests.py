#!/usr/bin/env python3
# Offline tests for the list of systems, the dashboard and its reports. Every system in here is made up.
import contextlib
import copy
import csv
import io
import json
import re
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import dashboard
import gates
import history
import network
import outputs
import readiness
import remote
import systems

SCENES = ROOT / "tests" / "scenarios"
NOW = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
ran = {}


def checked(scene, name, days=0, via=""):
	"""The result of a scenario under another name, `days` before NOW, passed off as a real one."""
	if scene not in ran:
		ran[scene] = gates.run(gates.defaults(), readiness.loadScenario(SCENES / (scene + ".json")), {"cloudflare": {"facing": "no"}})
	result = copy.deepcopy(ran[scene])
	result.update(system=name, simulated=False, via=via, time=(NOW - timedelta(days=days)).isoformat(timespec="seconds"))
	return result


class SystemsCase(unittest.TestCase):
	def setUp(self):
		folder = tempfile.TemporaryDirectory()
		self.addCleanup(folder.cleanup)
		self.place = Path(folder.name)
		self.ini = dict(outputs.STANDARD, systems_folder=str(self.place / "list"), blocks=[("Web servers", ["web*"]), ("Branch", ["10.20.0.0/16"])])

	def list(self, **more):
		return systems.listAll(self.ini, now=NOW, **more)

	def names(self, **more):
		return [(row["system"], row["state"]) for row in self.list(**more)]


class ListOfSystems(SystemsCase):
	def testOneEntryPerSystemWorstFirst(self):
		for scene, name in (("windows-pass", "one"), ("windows-pass-with-warnings", "two"), ("windows-blocked", "three")):
			systems.remember(self.ini, checked(scene, name))
			systems.remember(self.ini, checked(scene, name.upper()))
		self.assertEqual(self.names(), [("THREE", "blocked"), ("TWO", "warnings"), ("ONE", "passed")])
		self.assertEqual(systems.summary(self.list()), "3 systems: 1 passed, 1 passed with warnings, 1 blocked, 0 could not be checked")
		self.assertEqual(list((self.place / "list").glob("*.tmp")), [])

	def testNewestCountsWhateverTheOrder(self):
		for days in (5, 1, 9):
			systems.remember(self.ini, checked("windows-blocked" if days == 1 else "windows-pass", "one", days))
		row, = self.list()
		self.assertEqual((row["state"], row["days"], row["first"][:10], row["last_passed"][:10], len(row["trail"])), ("blocked", 1, "2026-11-22", "2026-11-26", 3))

	def testSimulationsAndTurnedOff(self):
		result = checked("windows-pass", "one")
		systems.remember(self.ini, dict(result, simulated=True))
		systems.remember(dict(self.ini, keep_systems=False), result)
		self.assertEqual(self.list(), [])

	def testSameNameAtAnotherAddressIsAnotherSystem(self):
		# many switches are called Switch. A good one must not hide a bad one
		systems.remember(self.ini, checked("windows-blocked", "Switch", via="SSH to 10.0.0.5"))
		systems.remember(self.ini, checked("windows-pass", "Switch", via="SSH to 10.0.0.6"))
		self.assertEqual([(row["address"], row["state"]) for row in self.list()], [("10.0.0.5", "blocked"), ("10.0.0.6", "passed")])
		with self.assertRaises(gates.SettingsError):
			systems.forget(self.ini, "switch")
		systems.forget(self.ini, "10.0.0.5")
		self.assertEqual(self.names(), [("Switch", "passed")])

	def testSameSystemByNameAndOnTheSpot(self):
		systems.remember(self.ini, checked("windows-blocked", "web01", 2))
		systems.remember(self.ini, checked("windows-pass", "web01", 1, "SSH to web01.example.com"))
		systems.remember(self.ini, checked("windows-pass", "web01", 0, "SSH to 10.0.0.9"))
		self.assertEqual(self.names(), [("web01", "passed")])

	def testCouldntBeChecked(self):
		systems.remember(self.ini, checked("windows-pass", "web01", 3, "SSH to 10.0.0.9"))
		systems.rememberMissed(self.ini, [("10.0.0.9", "10.0.0.9", "No answer"), ("typo", "typo", "No such name")])
		self.assertEqual(self.names(), [("web01", "unreached")])
		systems.rememberMissed(self.ini, [("core", "10.0.0.1", "No answer")], listed=True)
		self.assertEqual(self.names(), [("core", "unreached"), ("web01", "unreached")])
		for name, address in (("web01", "10.0.0.9"), ("SW-CORE-1", "10.0.0.1")):
			later = checked("windows-pass", name, via="SSH to " + address)
			later["time"] = (datetime.now(timezone.utc) + timedelta(minutes=1)).isoformat()
			systems.remember(self.ini, later)
		self.assertEqual(self.names(), [("SW-CORE-1", "passed"), ("web01", "passed")])

	def testAddReportsAndBadFiles(self):
		reports = self.place / "reports" / "deep"
		reports.mkdir(parents=True)
		for number, name in enumerate(("one", "two")):
			(reports / (name + ".txt")).write_text(history.encode(checked("windows-pass", name, number)))
		(reports / "sim.txt").write_text(history.encode(dict(checked("windows-pass", "three"), simulated=True)))
		(reports / "junk.txt").write_text("junk")
		self.assertEqual(systems.addReports(self.ini, self.place / "reports"), (2, 1))
		(self.place / "list" / "broken.json").write_text('{"format": "system-readiness-system", "version": 1, "system": []}')
		(self.place / "list" / "nonsense.json").write_text("[")
		self.assertEqual(self.names(), [("one", "passed"), ("two", "passed")])
		self.assertEqual([row["old"] for row in self.list()], [False, False])

	def testOldOnes(self):
		systems.remember(self.ini, checked("windows-pass", "one", 40))
		self.assertTrue(self.list(maxAge=30)[0]["old"])
		self.assertEqual(systems.forPrograms(self.list(maxAge=30)[0])["old"], "yes")

	def testBlocks(self):
		for name, via in (("web01", ""), ("db01", "SSH to 10.20.3.4"), ("db02", "SSH to 10.21.3.4"), ("db03", "")):
			systems.remember(self.ini, checked("windows-pass", name, via=via))
		self.assertEqual({row["system"]: row["block"] for row in self.list()}, {"web01": "Web servers", "db01": "Branch", "db02": "", "db03": ""})
		systems.setBlock(self.ini, [row for row in self.list() if row["system"] in ("web01", "db03")], "Lab")
		systems.remember(self.ini, checked("windows-blocked", "web01"))
		self.assertEqual({row["system"]: row["block"] for row in self.list()}, {"web01": "Lab", "db01": "Branch", "db02": "", "db03": "Lab"})

	def testSettings(self):
		path = self.place / "settings.ini"
		path.write_text("[output]\nkeep_systems = no\nsystems_folder = X\n[blocks]\nWeb servers = web*, 10.1.0.0/16\n")
		ini = outputs.load(path)
		self.assertEqual((ini["keep_systems"], ini["systems_folder"], ini["blocks"]), (False, "X", [("Web servers", ["web*", "10.1.0.0/16"])]))
		for wrong in ("Web = ", "Web = 10.1.0.0/99"):
			path.write_text("[blocks]\n" + wrong)
			with self.assertRaises(gates.SettingsError):
				outputs.load(path)

	def testAListThatCantBeWrittenDoesntStopTheRun(self):
		(self.place / "list").write_text("in the way")
		self.assertIn("is not lost", systems.quietly(systems.remember, self.ini, checked("windows-pass", "one")))


class Dashboard(SystemsCase):
	def fill(self):
		for number, (scene, name, days) in enumerate((("windows-pass", "web01", 1), ("windows-blocked", "web02", 2), ("ubuntu-pass", "db01", 0), ("windows-workstation-pass", "pc01", 30), ("cisco-ios-blocked", "sw01", 0))):
			systems.remember(self.ini, checked(scene, name, days))
		systems.remember(self.ini, checked("windows-blocked", "web01", 20))

	def testCounts(self):
		self.fill()
		rows = self.list()
		self.assertEqual(dashboard.ready(rows), (3, 60))
		self.assertEqual({name: sum(counts.values()) for name, _, counts in dashboard.split(rows, "Kind")}, {"Servers": 3, "Workstations": 1, "Network devices": 1})
		self.assertEqual({name for name, _, _ in dashboard.split(rows, "Operating system")}, {"Windows Server", "Windows", "Ubuntu", "Cisco IOS XE"})
		self.assertEqual(dashboard.split(rows, "Block")[-1][0], systems.REST)
		failing = {name: (red, warned) for name, red, warned in dashboard.openGates(rows)}
		self.assertEqual(failing["CrowdStrike agent"], (1, 0))
		points = dashboard.trend(rows, NOW)
		self.assertEqual((len(points), sum(points[-1][1].values()), points[-1][1]["blocked"], sum(points[0][1].values())), (12, 5, 2, 0))
		self.assertEqual(dashboard.trend([]), [])

	def testManySmallGroupsBecomeOne(self):
		self.ini["blocks"] = [("Block %d" % number, ["n%02d" % number]) for number in range(20)]
		for number in range(20):
			systems.remember(self.ini, checked("windows-pass", "n%02d" % number))
		parts = dashboard.split(self.list(), "Block")
		self.assertEqual((len(parts), parts[-1][0], sum(sum(counts.values()) for *_, counts in parts), len(parts[-1][1])), (dashboard.MAX_GROUPS + 1, dashboard.SMALLER, 20, 8))

	def testReports(self):
		self.fill()
		systems.remember(self.ini, checked("windows-blocked", "=evil|<script>alert(1)</script>"))
		systems.rememberMissed(self.ini, [("core", "10.0.0.1", "No answer\nTry again")], listed=True)
		paths = dashboard.export(self.list(), self.place / "out")
		self.assertEqual([path.name for path in paths], list(dashboard.REPORTS))
		texts = [path.read_text(encoding="utf-8-sig") for path in paths]
		self.assertNotIn("<script>alert", texts[0])
		self.assertNotRegex(texts[0], r"(?:src|href)=|https?://[^<\s]*\.(?:js|css)")
		table = list(csv.DictReader(io.StringIO(texts[1])))
		self.assertEqual(tuple(table[0]), systems.SYSTEM_COLUMNS)
		self.assertEqual((len(table), table[0]["status"], table[0]["error"][:9]), (7, "unreached", "No answer"))
		self.assertTrue(any(row["system"].startswith("'=evil") for row in table))
		found = list(csv.DictReader(io.StringIO(texts[2])))
		self.assertTrue(all(row["severity"] in ("red", "warning") and row["gate_id"] for row in found))
		self.assertTrue(any(row["fix"] for row in found))
		self.assertIn("**Confidential.**", texts[3])
		self.assertIn(r"=evil\|\<script\>", texts[3])
		width = [len(re.findall(r"(?<!\\)\|", line)) for line in texts[3].splitlines() if line.startswith("|")]
		self.assertLessEqual(set(width), {3, 6, 7})
		with self.assertRaises(gates.SettingsError):
			dashboard.export(self.list(), self.place / "out")
		dashboard.export([], self.place / "out", force=True)

	def testCommandLine(self):
		path = self.place / "settings.ini"
		path.write_text("[output]\nsystems_folder = %s\n" % self.ini["systems_folder"])

		def start(*args):
			out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
			with mock.patch.object(sys, "argv", ["readiness", "--settings", str(path), *args]), contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.TextIOWrapper(io.BytesIO())):
				code = readiness.main()
			out.flush()
			return code, out.buffer.getvalue().decode("utf-8")
		self.assertEqual(start("--systems")[0], 1)
		systems.remember(self.ini, checked("windows-pass", "one"))
		self.assertEqual(start("--systems")[0], 0)
		code, text = start("--systems", "--json", "-", "--export", str(self.place / "out"))
		self.assertEqual((code, json.loads(text)["systems"][0]["system"]), (0, "one"))
		self.assertEqual(start("--export", str(self.place / "out"))[0], 2)
		self.assertEqual(start("--export", str(self.place / "out"), "--force")[0], 0)
		self.assertEqual(start("--forget", "nobody")[0], 2)
		self.assertEqual(start("--forget", "ONE")[0], 1)
		# a device in a list that does not answer is on the list from then on
		(self.place / "devices.ini").write_text("[core]\nhost = 192.0.2.1\nkind = cisco-ios\n")
		with mock.patch.object(network, "open", side_effect=remote.ConnectError("No answer")):
			self.assertEqual(start("--devices", str(self.place / "devices.ini"))[0], 2)
			self.assertEqual(start("--device", "192.0.2.2")[0], 2)
		self.assertEqual([(row["system"], row["state"]) for row in systems.listAll(self.ini)], [("core", "unreached")])


class DashboardWindow(SystemsCase):
	def setUp(self):
		super().setUp()
		try:
			import tkinter
			self.root = tkinter.Tk()
		except (ImportError, RuntimeError) as error:
			self.skipTest("no window here: %s" % error)
		except Exception as error:
			if type(error).__name__ != "TclError":
				raise
			self.skipTest("no window here: %s" % error)
		self.errors = []
		self.root.report_callback_exception = lambda kind, error, trace: self.errors.append(error)

	def wait(self, screen):
		end = time.monotonic() + 30
		self.root.update()
		while screen.busy and time.monotonic() < end:
			self.root.update()
			time.sleep(0.02)
		self.root.update()

	def testScreen(self):
		import systems_window
		import widgets
		widgets.styles(self.root)
		left = []
		screen = systems_window.Systems(self.root, self.ini, left.append)
		screen.frame.pack(fill="both", expand=True)
		self.wait(screen)
		self.assertIn("No systems listed", str(screen.status["text"]))
		Dashboard.fill(self)
		screen.load()
		self.wait(screen)
		self.assertIn("5 systems", str(screen.status["text"]))
		for group in systems.GROUPS:
			screen.groupVariable().set(group)
			screen.regroup()
			self.root.update()
		chart = next(child for box in screen.charts.inside.winfo_children()[0].winfo_children() for child in box.winfo_children() if isinstance(child, systems_window.Chart))
		area = chart.areas[0]
		spot = area[0] + 5, area[1] + 5
		chart.hover(*spot)
		with mock.patch.object(chart, "winfo_pointerx", lambda: chart.winfo_rootx() + spot[0]), mock.patch.object(chart, "winfo_pointery", lambda: chart.winfo_rooty() + spot[1]):
			chart.show()
			box = chart.box
			# Windows sends this when the help box opens. The mouse is still there, so the same box has to stay
			chart.event_generate("<Leave>")
			self.root.update()
			self.assertIs(chart.box, box)
			self.assertTrue(box.winfo_viewable())
		chart.hide()
		# the keyboard gets to the same place as the mouse
		chart.mark(1)
		self.assertTrue(chart.find_withtag("mark"))
		wanted = chart.areas[1][4]
		chart.areas[chart.marked][5]()
		self.assertTrue(screen.allButton.winfo_manager(), wanted)
		screen.allButton.invoke()
		self.assertEqual((len(screen.shownRows), screen.allButton.winfo_manager()), (len(screen.rows), ""))
		screen.sort("system")
		names = [row["system"].lower() for row in screen.shownRows.values()]
		self.assertEqual(names, sorted(names))
		screen.sort("system")
		self.assertEqual([row["system"].lower() for row in screen.shownRows.values()], sorted(names, reverse=True))
		screen.sort("state")
		screen.showList({"group": ("Kind", {"Servers"}, "Servers")})
		self.assertEqual(len(screen.shownRows), 3)
		screen.showList({"gate": "CrowdStrike agent"})
		self.assertEqual([row["system"] for row in screen.shownRows.values()], ["web02"])
		screen.showList({"state": "passed"})
		self.assertEqual(len(screen.shownRows), 2)
		screen.find.set("ubuntu")
		self.assertEqual([row["system"] for row in screen.shownRows.values()], ["db01"])
		self.root.update()
		with mock.patch("tkinter.simpledialog.askstring", return_value="Lab"):
			screen.putInBlock()
			self.wait(screen)
			self.wait(screen)
		self.assertEqual([row["block"] for row in self.list() if row["system"] == "db01"], ["Lab"])
		self.root.update()
		with mock.patch("tkinter.messagebox.askyesno", return_value=True):
			screen.remove()
			self.wait(screen)
			self.wait(screen)
		self.assertEqual(len(self.list()), 4)
		out = self.place / "out"
		out.mkdir()
		with mock.patch("tkinter.filedialog.askdirectory", return_value=str(out)), mock.patch("tkinter.messagebox.askyesno", return_value=False):
			screen.export()
			self.wait(screen)
		self.assertEqual({path.name for path in out.iterdir()}, set(dashboard.REPORTS))
		screen.showCharts()
		self.root.update()
		screen.leave()
		self.assertEqual(left, [False])
		screen.frame.destroy()
		self.root.update()
		self.assertEqual(self.errors, [])
		self.root.destroy()


if __name__ == "__main__":
	unittest.main(verbosity=2)
