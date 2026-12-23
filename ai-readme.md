# System Readiness: maintainer handbook

Read this, then README.md, before changing the code. Update both and VERSION with any change.

## Rules

- **Neutral.** Sample data is fictitious. No real names, machines or paths in code, docs or tests. Exception: the certificate and fix list show the username of whoever ran the checks, on purpose.
- **Reaches out only when asked:** the CVE list, the Cloudflare question, `--remote`, `--device`, `--devices`, Azure. Passwords are left to ssh and Windows. API keys and SNMP passwords live in `network.Secrets`, in memory, one per device.
- **Stand-alone.** Standard library only, own Python in `runtime/`, no installs, no admin, no Node.js.
- **Never passes unchecked.** What cannot be measured fails. No change may turn an unreadable result into a pass.
- **Read only.** No command that changes the checked system. A test reads every command in `platforms.py`. Commands from a gate go through `device_shell.onlyLooks()`.
- **Tested on simulated systems only** (`SimSystem`, `tests/scenarios`). Real machines: `REAL-TEST.md`.
- Every error is trapped and logged with `crash_log.record()`. Never overwrite a file without asking.
- All text (interface, messages, documentation, comments) is written for an IT professional: technical reference style, direct, no hand-holding, no "ask someone else". Documentation uses no illustrative examples.
- Tabs, camelCase, comments on their own line. Versions x.y.z.

## Files in tools/

| File | Role |
|---|---|
| `readiness.py` | Start: window, `--guide`, `--cli` and the rest |
| `gates.py` | Settings, kinds of gate (`TYPES`), the checks, `run()`, `explain()` |
| `gates.default.json` | Standard gates. `gates.json` beside the tool wins once it exists |
| `fixes.py` | Steps and links; `forThisSystem` picks lines by prefix |
| `software.py`, `software_map.json` | Match installed programs to CVE records |
| `cve_feed.py` | NVD and CISA download into `data/cve.db` |
| `system_access.py` | Everything that touches the system; `RealSystem` and `SimSystem` |
| `remote.py`, `askpass.py` | Another system over SSH or PowerShell remoting: `RemoteLinux`, `RemoteWindows` answer the same questions as `RealSystem` |
| `common.py` | Words and helpers every kind of gate shares |
| `network_gates.py` | Gates for network devices and Azure: `TYPES`, `WHY`, `CHECKS`, and what to type on each make (`DO`) |
| `network.py` | `NetworkSystem` and `SimNetwork`: one device over API, SSH or SNMP. `devices.ini`, secrets |
| `platforms.py` | Every make: what to ask and how to read it. `KINDS` is the list |
| `device_shell.py`, `device_api.py`, `snmp.py` | The three ways in |
| `azure.py` | Azure Resource Manager, GET only: sign-in, `Appliance`, `discover()` |
| `outputs.py` | `settings.ini`, the JSON and CSV formats, delivery of reports, `last.json` |
| `fleet.py` | `--collect`: one overview of a folder of reports |
| `systems.py` | The list of every checked system: one JSON file each, the CSV and Markdown reports |
| `dashboard.py` | Counts for the charts, and the web page. `systems_window.py` draws the same numbers in the window |
| `certificate.py`, `pdf_writer.py` | PDFs |
| `history.py`, `past_checks.py` | Saved base64 records and their window |
| `window.py`, `gate_editor.py`, `widgets.py` | The window |
| `build_bundle.py`, `build_guide.py`, `build_support_dates.py` | Build computer only, not shipped |

## Traps

- Amazon Linux 2023 needs `--releasever=latest`, or it hides waiting fixes.
- yum 3 (Amazon Linux 2, Red Hat 7) takes `updateinfo list security`, not `--security`.
- NVD records for one Windows release list builds of other releases. Limits for another build family are ignored.
- The bundled Linux Python draws window text with plain bitmap fonts. The launcher uses the system's python3 when it has tkinter.
- `openSUSE` and `SLES` output of zypper was written from its documentation, not captured.

- `RemoteWindows.wrap` has to run the script block (`& %s`). A block that is only named answers with its own text.
- Start Windows PowerShell with `system_access.plainEnvironment()`, or PowerShell 7 hands it modules that do not fit.
- `system_access.role()` answers workstation or server and keeps the answer. In doubt it says server: a server gets more checks. Never turn that around.
- A `gates.json` saved before a new standard gate or gate field came along keeps working, but does not get the new gate. "Back to the standard gates" does.
- A lost connection raises `ConnectionLost` and ends the run without a result. Never turn it into a gate finding.
- NVD has dates and years as version limits. `software.affected()` calls those unknown unless the program counts in years too.
- SQLite does not take `file://server/share`. `cve_feed.address()` writes it the way it does.
- Reports are written straight to their place, because a drop folder may not allow renaming.
- `last.json` feeds the Foundry scripts. Its fields, `outputs.flat()` and both `output_schema.json` files have to stay the same, the tests check it.

- Readers in `platforms.py` answer topics and raise `CantTell` when they do not recognize the answer. An empty answer is not a good answer. "No telnet line found" only counts when the whole configuration was read, see `WHOLE`.
- Junos applies groups and keeps deactivated lines, PAN-OS keeps what Panorama pushed somewhere else. Both hide settings from a simple search.
- An XML element without children counts as false in Python. Compare with `None`.
- NVD lists Cisco and Juniper versions one by one and names no fixed version. Records for certain models are in the table `hardware` and only count for sure when the model fits.
- Lists made before the network gates have no `network` in their `meta` table. They still work for Windows; a network device asks for a new one.
- `gates.about()` keeps the gates for computers and those for network devices apart. Without any network gate in `gates.json` the standard ones are used.
- SNMPv3 encryption is AES-128 in plain Python, checked against the published numbers. No DES, no MD5, no AES-256: there is no one standard for that last one.

- `systems.py`: a name is not enough to tell systems apart, see `differ()`. Merging two systems could hide a blocked one behind a passed one. In doubt there are two entries.
- A failed connection to a typed address only marks a system that is already on the list. Only names from a list of devices are added as new.
- Results from simulations never go on the list. The tests take the mark off.
- Chart colors are in `dashboard.COLORS`. Red beside the darker amber of the chips is hard to tell apart when color blind, that is why the charts use a lighter one.

## Foundry app

`foundry/app`, built from CrowdStrike's published samples and never validated in a tenant. The CLI needs a sign-in for that. Do not guess action ids or field names of platform actions: the ones used here come from the samples. Sleep and collection writes were left out for that reason.

## Recipes

- **New kind of gate:** entry in `TYPES`, a check function, a row in `CHECKS`, steps in `fixes.py`, a test and a scenario.
- **New make of network device:** a topic table and an entry in `platforms.KINDS`, a pattern in `detect()`, its name in `CPES`, steps in `network_gates.DO`, a scenario called `<make>-pass`.
- **New program:** a line in `software_map.json` with its NVD vendor and product.
- **Release:** `readiness.py --update-cves`, `build_support_dates.py`, screenshots in `docs/images`, `build_guide.py` (needs reportlab), `build_bundle.py` (needs uv), then run the tests inside each unpacked bundle.

## Changelog

- **1.0.0:** first full release. User guide rewritten as a technical manual. Interface text, documentation and comments revised to technical style. No functional change.
- **0.4.0:** a list of every checked system, a dashboard with charts and blocks, and reports as web page, CSV and Markdown. Clearer window: the screens are tabs along the top, everything works with the keyboard, and sizes follow the screen's text size. User guide rewritten in plain words, with a part on sign-ins and on what goes where.
- **0.3.0:** network devices over SSH, API or SNMP, and appliances in Azure, with 15 gates of their own.
- **0.2.0:** Zscaler gate. Tells workstations and servers apart, and checks Cloudflare on servers only.
- **0.1.1:** wording for a public release. No change in how it works.
- **0.1.0:** first version.
