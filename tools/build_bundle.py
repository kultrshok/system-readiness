#!/usr/bin/env python3
# build_bundle: makes the stand-alone downloads for Windows and Linux in dist/. Needs uv on the build computer, never on the machines that run the tool.
"""python tools/build_bundle.py [windows-x64] [linux-x64] [linux-arm64]   (all three when none is named)"""

import gzip
import hashlib
import shutil
import subprocess
import sys
import tarfile
import zipfile
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
PYTHON = "3.13.18"
TARGETS = {"windows-x64": "windows-x86_64-none", "linux-x64": "linux-x86_64-gnu", "linux-arm64": "linux-aarch64-gnu"}
FILES = ["README.md", "REAL-TEST.md", "LICENSE", "THIRD-PARTY-NOTICES.md", "VERSION", "User Guide.pdf", "settings.ini", "devices.example.ini"]
MAINTAINER = {"build_bundle.py", "build_support_dates.py", "build_guide.py"}
# parts of Python the tool never uses
UNUSED = ["include", "share", "libs", "Scripts", "Lib/test", "Lib/idlelib", "Lib/ensurepip", "Lib/site-packages", "lib/python3.13/test", "lib/python3.13/idlelib", "lib/python3.13/ensurepip", "lib/python3.13/site-packages", "lib/pkgconfig"]


def aside(path):
	"""Old builds move away, they are not deleted."""
	if path.exists():
		place = DIST / "_old" / datetime.now().strftime("%Y%m%d-%H%M%S%f")
		place.mkdir(parents=True)
		shutil.move(path, place / path.name)


def python(target):
	name = "cpython-%s-%s" % (PYTHON, TARGETS[target])
	subprocess.run(["uv", "python", "install", name, "--install-dir", str(DIST / "_python"), "--no-bin"], check=True)
	return DIST / "_python" / name


def scrub(folder):
	"""uv writes the build computer's folder into a few Python settings files. Take it out, and prove that it is gone."""
	needles = {str(path).encode() for path in (DIST, ROOT, Path.home())} | {str(path).replace("\\", "\\\\").encode() for path in (DIST, ROOT)}
	for path in folder.rglob("*"):
		if path.is_symlink() or not path.is_file():
			continue
		data = path.read_bytes()
		for needle in sorted(needles, key=len, reverse=True):
			if needle in data and len(needle) > 6:
				if path.suffix in (".py", ".json", ".txt", ".cfg", ".pc", "") and b"\0" not in data:
					data = data.replace(needle, b"/opt/runtime")
					path.write_bytes(data)
				else:
					raise SystemExit("The build computer's folder is still in %s" % path)


def build(target):
	windows = target.startswith("windows")
	name = "SystemReadiness-%s-%s" % ((ROOT / "VERSION").read_text(encoding="utf-8").strip(), target)
	stage = DIST / name
	archive = DIST / (name + (".zip" if windows else ".tar.gz"))
	aside(stage)
	aside(archive)
	unused = {Path(item) for item in UNUSED}
	source = python(target).resolve()

	def skip(folder, names):
		here = Path(folder).resolve().relative_to(source)
		return [n for n in names if here / n in unused or n in ("__pycache__", "BUILD") or (windows and here == Path(".") and n == "python")]

	shutil.copytree(source, stage / "runtime", symlinks=True, ignore=skip)
	(stage / "tools").mkdir()
	for path in sorted((ROOT / "tools").iterdir()):
		if path.suffix in (".py", ".json") and path.name not in MAINTAINER:
			shutil.copy2(path, stage / "tools")
	shutil.copytree(ROOT / "tests", stage / "tests", ignore=shutil.ignore_patterns("__pycache__"))
	for item in FILES + (["System Readiness.cmd", "Scheduled Run.cmd", "Try a Simulation.cmd", "Run Tests.cmd"] if windows else ["system-readiness.sh", "run-tests.sh"]):
		shutil.copy2(ROOT / item, stage)
	shutil.copytree(ROOT / "gpo", stage / "gpo")
	if windows:
		(stage / "settings.ini").write_bytes((stage / "settings.ini").read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
		for path in stage.glob("*.cmd"):
			path.write_bytes(path.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"))
		(stage / "data").mkdir()
		shutil.copy2(ROOT / "data" / "cve.db", stage / "data")
	scrub(stage)
	if windows:
		with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as out:
			for path in sorted(stage.rglob("*")):
				if path.is_file():
					out.write(path, path.relative_to(DIST))
	else:
		def plain(item):
			item.uid = item.gid = 0
			item.uname = item.gname = "root"
			return item
		with tarfile.open(archive, "w:gz") as out:
			out.add(stage, name, filter=plain)
	seal(archive)


def seal(archive):
	digest = hashlib.sha256(archive.read_bytes()).hexdigest()
	archive.with_name(archive.name + ".sha256").write_text("%s  %s\n" % (digest, archive.name), encoding="ascii", newline="\n")
	print("%s  %.1f MB" % (archive.name, archive.stat().st_size / 1e6))


def buildApp():
	"""The Foundry app as its own small download."""
	archive = DIST / ("SystemReadiness-%s-foundry-app.zip" % (ROOT / "VERSION").read_text(encoding="utf-8").strip())
	aside(archive)
	with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as out:
		for path in sorted((ROOT / "foundry").rglob("*")):
			if path.is_file():
				out.write(path, path.relative_to(ROOT))
	seal(archive)


def main():
	wanted = sys.argv[1:] or list(TARGETS)
	if set(wanted) - set(TARGETS):
		print(__doc__)
		return 2
	DIST.mkdir(exist_ok=True)
	for target in wanted:
		build(target)
	buildApp()
	packed = DIST / "cve.db.gz"
	with open(ROOT / "data" / "cve.db", "rb") as source, gzip.GzipFile(packed, "wb", 9, mtime=0) as out:
		shutil.copyfileobj(source, out)
	return 0


if __name__ == "__main__":
	import crash_log
	sys.exit(crash_log.run("SystemReadiness", main))
