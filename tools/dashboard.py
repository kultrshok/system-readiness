#!/usr/bin/env python3
# dashboard: counts what the charts show, and makes the page and the files that show them outside this tool.
"""The window (systems_window.py) and the page draw the same numbers from here. The page needs no internet and no other files."""

import html
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import gates
import outputs
import systems
from systems import BLOCKED, PASSED, UNREACHED, WARNINGS, WORDS

# good, warning and bad, checked for color blindness. Charts also carry text labels, so color is never the only indicator
COLORS = {PASSED: "#15803D", WARNINGS: "#F2B134", BLOCKED: "#B91C1C", UNREACHED: "#9CA3AF"}
# from good to bad, the order inside every bar
STACK = (PASSED, WARNINGS, BLOCKED, UNREACHED)
POINTS = 12
MAX_GROUPS, MAX_GATES = 12, 8
SMALLER = "All smaller ones"
REPORTS = ("dashboard.html", "systems.csv", "findings.csv", "systems.md")


def ready(rows):
	"""(how many could go to work, percent)"""
	good = sum(row["state"] in (PASSED, WARNINGS) for row in rows)
	return good, round(100 * good / len(rows)) if rows else 0


def split(rows, group):
	"""[(name, group names it stands for, {state: count})], largest first. Many small groups become one."""
	name = systems.GROUPS[group]
	parts = {}
	for row in rows:
		parts.setdefault(name(row), []).append(row)
	order = sorted(parts, key=lambda key: (key == systems.REST, -len(parts[key]), key.lower()))
	shown = [(key, {key}, systems.count(parts[key])) for key in order[:MAX_GROUPS]]
	rest = order[MAX_GROUPS:]
	if rest:
		shown.append((SMALLER, set(rest), systems.count([row for key in rest for row in parts[key]])))
	return shown


def openGates(rows):
	"""[(gate name, systems where it is red, systems where it is a warning)], the most common first."""
	found = {}
	for row in rows:
		for gate in (row["result"] or {"gates": []})["gates"]:
			if gate["status"] in (gates.RED, gates.WARNING):
				found.setdefault(gate["name"], [0, 0])[gate["status"] == gates.WARNING] += 1
	return sorted(((name, *numbers) for name, numbers in found.items()), key=lambda item: (-item[1] - item[2], -item[1], item[0].lower()))[:MAX_GATES]


def trend(rows, now=None):
	"""[(day, {state: count})] for the last twelve weeks, or the last twelve days while the list is new. A system counts from its first check on."""
	now = now or datetime.now(timezone.utc)
	trails = [[(systems.moment(when), state) for when, state in row["trail"]] for row in rows if row["trail"]]
	if not trails:
		return []
	step = timedelta(days=1 if now - min(trail[0][0] for trail in trails) < timedelta(days=POINTS) else 7)
	points = []
	for number in range(POINTS - 1, -1, -1):
		at = now - number * step
		counts = dict.fromkeys(systems.ORDER, 0)
		for trail in trails:
			state = next((state for when, state in reversed(trail) if when <= at), None)
			if state:
				counts[state] += 1
		points.append((at.astimezone().date(), counts))
	return points


def words(counts):
	"""The numbers of one bar in words, for hover help and screen readers."""
	return ", ".join("%s: %d" % (WORDS[state], counts[state]) for state in STACK if counts[state]) or "Nothing yet"


# ------------------------------------------------------------ the page
STYLE = """:root{color-scheme:light}*{box-sizing:border-box}body{font:15px/1.5 "Segoe UI","DejaVu Sans",sans-serif;margin:0;background:#f3f4f6;color:#1f2937}
header{background:#1f3a5f;color:#fff;padding:18px 28px}h1{margin:0;font-size:24px}header p{margin:4px 0 0;color:#d6e0ec}main{padding:20px 28px;max-width:1400px;margin:auto}
h2{font-size:16px;margin:0 0 12px;color:#1f3a5f}button{font:inherit;color:inherit;text-align:left;background:none;border:0;padding:0;cursor:pointer}button:focus-visible{outline:3px solid #1d4ed8;outline-offset:2px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:12px}.tile,.card{background:#fff;border:1px solid #d1d5db;padding:14px 18px}.tile b{display:block;font-size:30px;line-height:1.2}.tile[aria-pressed=true]{outline:3px solid #1f3a5f}
.dot{display:inline-block;width:11px;height:11px;margin-right:7px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(440px,100%),1fr));gap:12px;margin-bottom:12px}
.legend{display:flex;flex-wrap:wrap;gap:4px 16px;margin:0 0 12px;font-size:13px}.row{display:grid;grid-template-columns:minmax(90px,34%) 1fr 44px;gap:10px;align-items:center;width:100%;padding:4px 0}button.row:hover{background:#f3f4f6}.row span:first-child{overflow-wrap:anywhere}.row span:last-child{font-variant-numeric:tabular-nums}
.bar{display:flex;gap:2px;height:20px}.bar i{display:block;height:100%;min-width:3px}.group{display:none}.group.on{display:block}.pick button{border:1px solid #d1d5db;padding:3px 12px;margin:0 6px 10px 0}.pick button[aria-pressed=true]{background:#1f3a5f;color:#fff}
.time{grid-column:1/-1}.plot{display:grid;grid-template-columns:auto 1fr;gap:0 8px}.axis{display:flex;flex-direction:column;justify-content:space-between;height:178px;margin-top:12px;font-size:12px;color:#4b5563;text-align:right}.columns{display:flex;align-items:flex-end;gap:6px;height:190px;border-bottom:1px solid #c2c2c2}.columns div{flex:1;max-width:90px;display:flex;flex-direction:column-reverse;gap:2px;align-items:center}.columns i{display:block;width:100%;max-width:24px}.days{display:flex;gap:6px;font-size:12px;color:#4b5563}.days span{flex:1;max-width:90px;text-align:center}
.tools{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:10px}.tools input{font:inherit;padding:6px 10px;border:1px solid #9ca3af;min-width:230px}.tools button{border:1px solid #9ca3af;padding:6px 12px}
.wide{overflow-x:auto}table{border-collapse:collapse;width:100%}th{background:#1f3a5f;color:#fff;text-align:left}th,td{padding:7px 10px;border-bottom:1px solid #d1d5db;vertical-align:top}td{overflow-wrap:break-word}td:first-child{white-space:nowrap}
pre{white-space:pre-wrap;font:13px/1.45 inherit;font-family:inherit;margin:6px 0}summary{cursor:pointer}[hidden]{display:none!important}@media print{.tools,.pick{display:none}}"""

SCRIPT = """(function(){var on={},rows=[].slice.call(document.querySelectorAll('tbody tr')),find=document.getElementById('find'),said=document.getElementById('said');
function show(){var n=0,t=find.value.toLowerCase();rows.forEach(function(r){var ok=!t||r.textContent.toLowerCase().indexOf(t)>=0;for(var k in on)if(JSON.parse(r.getAttribute('data-'+k)).every(function(v){return on[k].indexOf(v)<0}))ok=false;r.hidden=!ok;if(ok)n++});
var w=[];for(var k in on)w.push(on[k].label);said.textContent=n+' of '+rows.length+' systems'+(w.length?': '+w.join(', '):'');[].forEach.call(document.querySelectorAll('.tile[data-key]'),function(b){b.setAttribute('aria-pressed',String(!!on.state&&on.state.label===b.getAttribute('data-label')))})}
document.addEventListener('click',function(e){var b=e.target.closest('button');if(!b)return;if(b.id==='all'){on={};find.value=''}else if(b.hasAttribute('data-tab')){[].forEach.call(document.querySelectorAll('.group'),function(g){g.classList.toggle('on',g.id===b.getAttribute('data-tab'))});[].forEach.call(document.querySelectorAll('[data-tab]'),function(x){x.setAttribute('aria-pressed',String(x===b))});return}
else if(b.hasAttribute('data-key')){var k=b.getAttribute('data-key');if(k==='state'&&on.state&&on.state.label===b.getAttribute('data-label'))delete on.state;else{on[k]=JSON.parse(b.getAttribute('data-values'));on[k].label=b.getAttribute('data-label')}if(k!=='state')document.getElementById('list').scrollIntoView()}else return;show()});
find.addEventListener('input',show);show()})()"""


def e(value):
	return html.escape(str(value), quote=True)


def values(names):
	return e(json.dumps(sorted(names)))


def legend(states=STACK):
	return "<p class=\"legend\">%s</p>" % "".join("<span><i class=\"dot\" style=\"background:%s\"></i>%s</span>" % (COLORS[state], e(WORDS[state])) for state in states)


def bar(key, label, names, parts, most, tip):
	"""One clickable line: name, bar, total. `parts` is [(color, count)]."""
	total = sum(number for _, number in parts)
	return "<button class=\"row\" data-key=\"%s\" data-values=\"%s\" data-label=\"%s\" title=\"%s\" aria-label=\"%s\"><span>%s</span><span class=\"bar\" style=\"width:%.2f%%\">%s</span><span>%d</span></button>" % (
		key, values(names), e(label), e(tip), e("%s, %d. %s" % (label, total, tip)), e(label), 100 * total / most, "".join("<i style=\"background:%s;flex:%d\"></i>" % part for part in parts if part[1]), total)


def page(rows, when):
	good, percent = ready(rows)
	counts = systems.count(rows)
	out = ["<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>System readiness dashboard</title><style>%s</style></head><body>" % STYLE]
	out.append("<header><h1>System readiness dashboard</h1><p>%s, made %s. Confidential: this shows what is wrong with your systems.</p></header><main>" % (e(gates.plural(len(rows), "system")), e(when.strftime("%Y-%m-%d %H:%M"))))
	out.append("<div class=\"tiles\"><div class=\"tile\"><b>%d%%</b>ready: %d of %d</div>" % (percent, good, len(rows)))
	out += ["<button class=\"tile\" aria-pressed=\"false\" data-key=\"state\" data-values=\"%s\" data-label=\"%s\"><b>%d</b><i class=\"dot\" style=\"background:%s\"></i>%s</button>" % (values([state]), e(WORDS[state]), counts[state], COLORS[state], e(WORDS[state])) for state in STACK]
	out.append("</div><div class=\"grid\"><section class=\"card\"><h2>Where they are</h2><div class=\"pick\">")
	first = startGroup(rows)
	for number, group in enumerate(systems.GROUPS):
		out.append("<button data-tab=\"group%d\" aria-pressed=\"%s\">%s</button>" % (number, str(group == first).lower(), e(group)))
	out.append("</div>" + legend())
	for number, group in enumerate(systems.GROUPS):
		parts = split(rows, group)
		most = max((sum(part[2].values()) for part in parts), default=1)
		out.append("<div class=\"group%s\" id=\"group%d\">%s</div>" % (" on" if group == first else "", number, "".join(bar("group%d" % number, name, names, [(COLORS[state], numbers[state]) for state in STACK], most, words(numbers)) for name, names, numbers in parts)))
	out.append("</section><section class=\"card\"><h2>What fails most</h2>")
	failing = openGates(rows)
	if failing:
		out.append("<p class=\"legend\"><span><i class=\"dot\" style=\"background:%s\"></i>Red</span><span><i class=\"dot\" style=\"background:%s\"></i>Warning</span></p>" % (COLORS[BLOCKED], COLORS[WARNINGS]))
		out += [bar("gate", name, [name], [(COLORS[BLOCKED], red), (COLORS[WARNINGS], warned)], max(item[1] + item[2] for item in failing), "Red: %d, warning: %d" % (red, warned)) for name, red, warned in failing]
	else:
		out.append("<p>Nothing. No gate is red or a warning.</p>")
	out.append("</section><section class=\"card time\"><h2>Over time</h2>" + legend())
	points = trend(rows)
	most = max([sum(numbers.values()) for _, numbers in points] + [1])
	out.append("<div class=\"plot\"><div class=\"axis\"><span>%d</span><span>0</span></div><div class=\"columns\">%s</div><span></span><div class=\"days\">%s</div></div></section></div>" % (
		most,
		"".join("<div title=\"%s\">%s</div>" % (e("%s. %s" % (day.strftime("%b %d"), words(numbers))), "".join("<i style=\"background:%s;height:%.1fpx\"></i>" % (COLORS[state], 170 * numbers[state] / most) for state in STACK if numbers[state])) for day, numbers in points),
		"".join("<span>%s</span>" % (e(day.strftime("%b %d")) if number % 2 else "") for number, (day, _) in enumerate(points))))
	out.append("<section class=\"card\" id=\"list\"><h2>Systems</h2><div class=\"tools\"><input id=\"find\" type=\"search\" aria-label=\"Find a system\" placeholder=\"Find a system\"><button id=\"all\">Show all</button><span id=\"said\" role=\"status\"></span></div><div class=\"wide\"><table><thead><tr><th>Result</th><th>System</th><th>Block</th><th>Operating system</th><th>Checked</th><th>What to do</th></tr></thead><tbody>")
	for row in rows:
		out.append(line(row))
	out.append("</tbody></table></div></section></main><script>%s</script></body></html>\n" % SCRIPT)
	return "".join(out)


def line(row):
	whole = systems.forPrograms(row)
	result = row["result"] or {"gates": []}
	todo = [gate for gate in result["gates"] if gate["status"] in (gates.RED, gates.WARNING)]
	detail = e(whole["error"].split("\n")[0]) if row["unreached"] else "" if todo else "Nothing"
	if todo:
		detail += "<details><summary>%s</summary>%s</details>" % (e(", ".join(gate["name"] for gate in todo)), "".join("<pre>%s</pre>" % e(gates.explain(gate)) for gate in todo))
	tags = {"state": [row["state"]], "gate": [gate["name"] for gate in todo]}
	tags.update(("group%d" % number, [name(row)]) for number, name in enumerate(systems.GROUPS.values()))
	return "<tr%s><td><i class=\"dot\" style=\"background:%s\"></i>%s</td><td>%s%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
		"".join(" data-%s=\"%s\"" % (key, values(names)) for key, names in tags.items()), COLORS[row["state"]], e(WORDS[row["state"]]), e(row["system"]), "<br>" + e(row["address"]) if row["address"] and row["address"] != row["system"] else "",
		e(row["block"]), e(whole["os"]), e(whole["checked"][:16].replace("T", " ") or "Never") + (" (old)" if row["old"] else ""), detail)


def startGroup(rows):
	"""Blocks when there are any, or else the kind of system."""
	return "Block" if any(row["block"] for row in rows) else "Kind"


def export(rows, target, force=False):
	"""Every report in the target folder. Returns their paths."""
	target = Path(target)
	there = [name for name in REPORTS if (target / name).exists()]
	if there and not force:
		raise gates.SettingsError("%s already has %s. Add --force to replace them." % (target, ", ".join(there)))
	when = datetime.now()
	texts = page(rows, when), systems.systemsCsv(rows), systems.findingsCsv(rows), systems.markdown(rows, when)
	return [outputs.put(target, name, text.encode("utf-8")) for name, text in zip(REPORTS, texts)]
