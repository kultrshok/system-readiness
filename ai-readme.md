# System Readiness: maintainer handbook

Read this, then README.md, before changing the code. Update both and VERSION with any change.

## Rules

- **Neutral.** Sample data is made up. No real names, machines or paths in code, docs or tests. Exception: the certificate and fix list show the username of whoever ran the checks, on purpose.
- **Reaches out only when asked:** the CVE list, the Cloudflare question, `--remote`. Passwords are left to ssh and Windows.
- **Stand-alone.** Standard library only, own Python in `runtime/`, no installs, no admin, no Node.js.
- **Never passes unchecked.** What can't be measured fails. No change may turn "couldn't look" into a pass.
- **Only looks.** No command that changes the checked system.
- **Tested on made-up systems only** (`SimSystem`, `tests/scenarios`). Real machines: `REAL-TEST.md`.
- Every error is trapped and logged with `crash_log.record()`. Never overwrite a file without asking.
- Text for people: short, spoken, a security trainer's voice. Say why, then the steps.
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
| `outputs.py` | `settings.ini`, the JSON and CSV formats, delivery of reports, `last.json` |
| `fleet.py` | `--collect`: one overview of a folder of reports |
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
- Start Windows PowerShell with `system_access.plainEnvironment()`, or PowerShell 7 hands it modules that don't fit.
- `system_access.role()` answers workstation or server and keeps the answer. In doubt it says server: a server gets more checks. Never turn that around.
- A `gates.json` saved before a new standard gate or gate field came along keeps working, but doesn't get the new gate. "Back to the standard gates" does.
- A lost connection raises `ConnectionLost` and ends the run without a result. Never turn it into a gate finding.
- NVD has dates and years as version limits. `software.affected()` calls those unknown unless the program counts in years too.
- SQLite doesn't take `file://server/share`. `cve_feed.address()` writes it the way it does.
- Reports are written straight to their place, because a drop folder may not allow renaming.
- `last.json` feeds the Foundry scripts. Its fields, `outputs.flat()` and both `output_schema.json` files have to stay the same, the tests check it.

## Foundry app

`foundry/app`, built from CrowdStrike's published samples and never validated in a tenant. The CLI needs a sign-in for that. Don't guess action ids or field names of platform actions: the ones used here come from the samples. Sleep and collection writes were left out for that reason.

## Recipes

- **New kind of gate:** entry in `TYPES`, a check function, a row in `CHECKS`, steps in `fixes.py`, a test and a scenario.
- **New program:** a line in `software_map.json` with its NVD vendor and product.
- **Release:** `readiness.py --update-cves`, `build_support_dates.py`, screenshots in `docs/images`, `build_guide.py` (needs reportlab), `build_bundle.py` (needs uv), then run the tests inside each unpacked bundle.

## Changelog

- **0.2.0:** Zscaler gate. Tells workstations and servers apart, and checks Cloudflare on servers only.
- **0.1.1:** wording for a public release. No change in how it works.
- **0.1.0:** first version.
