#!/usr/bin/env python3
# pdf_writer: just enough PDF for a one-column document. Standard library only, so the tool has nothing to install.
"""Doc() keeps a cursor that moves down the page and starts a new page when it runs out of room. Units are points, US Letter."""

import zlib
from datetime import datetime

WIDTH, HEIGHT, MARGIN = 612, 792, 60
# advance widths of the built-in fonts for characters 32 to 126, in 1/1000 of the font size
REGULAR = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584]
BOLD = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584]


def encode(text):
	return str(text).encode("cp1252", "replace")


def textWidth(text, size, bold=False):
	table = BOLD if bold else REGULAR
	return sum(table[c - 32] if 32 <= c < 127 else 556 for c in encode(text)) * size / 1000


def literal(text):
	return b"(" + encode(text).replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)").replace(b"\r", b" ").replace(b"\n", b" ") + b")"


def color(value):
	return " ".join("%.3f" % (int(value[i:i + 2], 16) / 255) for i in (1, 3, 5))


def wrap(text, size, width, bold=False):
	lines, line = [], ""
	for word in str(text).split():
		while textWidth(word, size, bold) > width:
			cut = len(word)
			while cut > 1 and textWidth(word[:cut], size, bold) > width:
				cut -= 1
			if line:
				lines.append(line)
				line = ""
			lines.append(word[:cut])
			word = word[cut:]
		joined = (line + " " + word).strip()
		if textWidth(joined, size, bold) > width:
			lines.append(line)
			joined = word
		line = joined
	return lines + [line] if line or not lines else lines


class Doc:
	def __init__(self, title, author, footer=""):
		self.title, self.author, self.footer = title, author, footer
		self.pages = []
		self.newPage()

	def newPage(self):
		self.pages.append([])
		self.y = HEIGHT - MARGIN

	def room(self, height):
		if self.y - height < MARGIN + 20:
			self.newPage()

	def draw(self, code):
		self.pages[-1].append(code if isinstance(code, bytes) else code.encode("ascii"))

	def rect(self, x, y, width, height, fill):
		self.draw("%s rg %.1f %.1f %.1f %.1f re f" % (color(fill), x, y, width, height))

	def put(self, x, y, text, size=10, bold=False, ink="#1F2937"):
		self.draw(("BT /%s %.1f Tf %s rg %.1f %.1f Td " % ("F2" if bold else "F1", size, color(ink), x, y)).encode("ascii") + literal(text) + b" Tj ET")

	def text(self, text, size=10, bold=False, ink="#1F2937", x=MARGIN, width=None, center=False, gap=4):
		"""Wrapped text at the cursor."""
		width = width or WIDTH - MARGIN - x
		for line in wrap(text, size, width, bold):
			self.room(size * 1.35)
			self.y -= size * 1.35
			self.put(x + (width - textWidth(line, size, bold)) / 2 if center else x, self.y, line, size, bold, ink)
		self.y -= gap

	def data(self):
		for number, page in enumerate(self.pages, 1):
			page.append(("BT /F1 8 Tf %s rg %d 36 Td " % (color("#6B7280"), MARGIN)).encode("ascii") + literal("%s   Page %d of %d" % (self.footer, number, len(self.pages))) + b" Tj ET")
		count = len(self.pages)
		kids = " ".join("%d 0 R" % (6 + 2 * n) for n in range(count))
		stamp = datetime.now().strftime("D:%Y%m%d%H%M%S").encode("ascii")
		objects = [
			b"<< /Type /Catalog /Pages 2 0 R >>",
			("<< /Type /Pages /Kids [%s] /Count %d >>" % (kids, count)).encode("ascii"),
			b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
			b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>",
			b"<< /Title " + literal(self.title) + b" /Author " + literal(self.author) + b" /CreationDate (" + stamp + b") >>",
		]
		for number, page in enumerate(self.pages):
			objects.append(("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>" % (WIDTH, HEIGHT, 7 + 2 * number)).encode("ascii"))
			body = zlib.compress(b"\n".join(page))
			objects.append(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(body) + body + b"\nendstream")
		out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
		places = []
		for number, item in enumerate(objects, 1):
			places.append(len(out))
			out += b"%d 0 obj\n" % number + item + b"\nendobj\n"
		start = len(out)
		out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
		for place in places:
			out += b"%010d 00000 n \n" % place
		out += b"trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objects) + 1, start)
		return bytes(out)
