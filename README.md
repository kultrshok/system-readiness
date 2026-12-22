# System Readiness 0.1.1

Checks one Windows or Linux system against a set of gates before it goes to work, tells you why anything failed and how to fix it, and writes a certificate when it passes.

Nothing to install, no admin rights, no dependencies. It only looks. It never changes the system.

## Start

| System | What to do |
|---|---|
| Windows | Unzip the folder, double-click `System Readiness.cmd` |
| Linux with a desktop | Unpack it, run `./system-readiness.sh` |
| Linux server | The same command walks you through in the terminal |
| Just practicing | `Try a Simulation.cmd`, or `./system-readiness.sh --simulate tests/scenarios/amazon-blocked.json` |
| Another system | **Another system** in the window, or `--remote web01`. Linux over SSH, Windows over PowerShell remoting. IP addresses work too |
| From a share or a stick | Start it from there. Several computers can use one copy at the same time |
| Every computer you have | Group Policy, see `gpo/README.md` |
| CrowdStrike Fusion SOAR | The Foundry app, see `foundry/README.md` in the source or its own download |

`User Guide.pdf` has the full story with screenshots.

## Standard gates

A suite of common tools was selected as a draft. Swap them for the ones you use: every gate can be changed, switched off or removed, and you can add your own.

| Gate | If it fails |
|---|---|
| CrowdStrike agent installed and running | Red |
| System updates installed, no restart waiting, system still supported | Red |
| No known CVEs in installed software | Red |
| Cloudflare in place when the system is internet facing. Servers only | Red |
| Zscaler agent installed | Red |
| Tanium agent installed | Red |
| Cribl agent installed | Warning |

Red blocks the certificate. A warning is printed on it. Something that can't be checked counts as failed.

The tool tells workstations and servers apart. Windows says which one it is. On Linux it goes by the edition, the kind of computer and whether it starts with a desktop. In doubt it's a server, because servers get more checks. Under **Edit gates** you pick for each gate whether it's for workstations, servers or both.

Change all of it under **Edit gates**, or in `gates.json`. The kinds you can add: agent or service, program or package, file or folder, network port, registry value, question.

Already have your own `gates.json`? It keeps working as it is. New standard gates only show up after **Back to the standard gates**, or when you add them yourself.

## Good to know

- Windows programs are compared with a CVE list from nvd.nist.gov and www.cisa.gov. The comparing happens on your computer; the list of programs isn't sent anywhere. Linux uses the distribution's own advisories.
- Every run is kept in `history/` as a base64 string with the checks and the certificate inside. Base64 isn't encryption: anyone with the string can read it.
- No internet on the system: carry `cve.db` over from one that has it, then **Load CVE list**.
- What gets written, where and how it runs unattended is in `settings.ini`.
- For scripts: `--json -` gives only JSON, `--cli` gives text. Exit code 0 passed, 1 blocked, 2 couldn't run and says why. `--help` lists the rest.
- One overview of all reports in a folder: `--collect FOLDER --to FOLDER --expected names.txt`.
- Errors go to `%APPDATA%\SystemReadiness\logs\errors.log` or `~/.config/SystemReadiness/logs/errors.log`.
- It was built and tested on made-up systems. Work through `REAL-TEST.md` before relying on it.

This product uses data from the NVD API but is not endorsed or certified by the NVD.

MIT license. See `LICENSE` and `THIRD-PARTY-NOTICES.md`.

## The JSON for other programs

`--json FILE`, `--json -` or `json` under `formats` in `settings.ini`. `format` is `system-readiness-result` and `version` is 1. Within a version, fields are only added.

| Field | What it is |
|---|---|
| `status` | `passed`, `blocked` or `error` |
| `exit_code` | 0, 1 or 2 |
| `system`, `os`, `role`, `time`, `via` | Which system, workstation or server, when, and how it was reached (empty = on the spot) |
| `blocked`, `warned` | Names of the gates |
| `gates` | Every gate with a stable `id`, `status` (`pass`, `warning`, `red`, `na`), `summary` and `findings` with `fix` steps and `links` |
| `error` | Only with `status` `error`: why it couldn't run |

## Before you rely on it

This is an early version. It was tested on Windows 11 and Ubuntu, and against made-up systems for the rest. `REAL-TEST.md` is the checklist for trying it on your own test machines.

CrowdStrike, Falcon, Tanium, Cribl, Cloudflare, Zscaler and the other product names belong to their owners. This tool isn't made, endorsed or supported by them.
