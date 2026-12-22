# System Readiness 0.4.0

Checks a Windows or Linux system, a network device or a cloud appliance against a set of gates before it goes to work, tells you why anything failed and how to fix it, and writes a certificate when it passes.

Nothing to install, no admin rights, no dependencies. It only looks. It never changes the system.

## Start

| System | What to do |
|---|---|
| Windows | Unzip the folder, double-click `System Readiness.cmd` |
| Linux with a desktop | Unpack it, run `./system-readiness.sh` |
| Linux server | The same command walks you through in the terminal |
| Just practicing | `Try a Simulation.cmd`, or `./system-readiness.sh --simulate tests/scenarios/amazon-blocked.json` |
| Another system | **Another system** in the window, or `--remote web01`. Linux over SSH, Windows over PowerShell remoting. IP addresses work too |
| A switch, router or firewall | **Another system**, pick the make. Or `--device core-sw01 --kind cisco-ios --user me` |
| An appliance in Azure | The same, with its Azure resource ID. **Find in Azure** or `--find-azure azure-devices.ini` lists them all |
| All your network devices | Copy `devices.example.ini` to `devices.ini`, fill it in, then `--devices devices.ini` |
| See all your systems at once | **Dashboard** in the window, or `--systems` |
| From a share or a stick | Start it from there. Several computers can use one copy at the same time |
| Every computer you have | Group Policy, see `gpo/README.md` |
| CrowdStrike Fusion SOAR | The Foundry app, see `foundry/README.md` in the source or its own download |

`User Guide.pdf` walks you through it in plain words, with screenshots: how to use it, where a sign-in is needed, and what goes where when you set it up for everybody.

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

Network devices and cloud appliances have gates of their own, see below.

Red blocks the certificate. A warning is printed on it. Something that can't be checked counts as failed.

The tool tells workstations and servers apart. Windows says which one it is. On Linux it goes by the edition, the kind of computer and whether it starts with a desktop. In doubt it's a server, because servers get more checks. Under **Edit gates** you pick for each gate whether it's for workstations, servers or both.

Change all of it under **Edit gates**, or in `gates.json`. The kinds you can add: agent or service, program or package, file or folder, network port, registry value, question.

Already have your own `gates.json`? It keeps working as it is. New standard gates only show up after **Back to the standard gates**, or when you add them yourself.

## Network devices and Azure

| Make | API | SSH |
|---|---|---|
| Cisco IOS, IOS XE, IOS XR, ASA | | yes |
| Cisco NX-OS, Arista EOS, Palo Alto PAN-OS, Fortinet FortiOS | yes | yes |
| Juniper Junos, Aruba AOS-CX and AOS-S, Check Point Gaia | | yes |
| F5 BIG-IP, Cisco Meraki | yes | |
| Anything else | SNMP only: version and ports | |

SNMP (v2c, or v3 with SHA and AES-128) works as an extra way in for every make except Meraki. It can't tell much, so on its own most gates stay red.

| Gate | If it fails |
|---|---|
| At or above the version you approved. Fill in yours under **Edit gates** | Warning |
| No known CVEs in its software | Red |
| Clock in sync | Red |
| Logs sent to a server | Red |
| No telnet, no plain HTTP, no SNMP name like public. SNMP v2c with its own name is a warning | Red |
| Central sign-in | Warning |
| Configuration saved | Red |
| Hardware fine. High load is a warning | Red |
| Failover partner ready, when there is one | Red |
| Azure: running and healthy | Red |
| Azure: management ports not open to the whole internet | Red |
| Azure: IP forwarding on and routes that lead to the appliance | Red |
| Azure: survives the loss of one machine or zone | Warning |
| Azure Firewall, VPN gateway, Application Gateway: logs are kept | Red |
| Azure Firewall, VPN gateway, Application Gateway: protection turned on | Red |

- **It only looks.** Show and get commands, GET requests. Two things look different and aren't: F5 answers a clock question through its `util/bash` address, and FortiGates with virtual domains need `config global` before they show their settings.
- Use an account that may see the whole configuration, but not change it. F5 only answers the clock question to an administrator.
- **Passwords:** SSH asks for its own. API keys and SNMP passwords come from environment variables or are asked once. They stay in memory. `devices.example.ini` has the names.
- **Certificates:** most devices sign their own. The tool shows the fingerprint and sends nothing until you've confirmed that one.
- **Azure:** your `az login` sign-in, or an app registration in `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET`. The Reader role is enough. `AZURE_CLOUD` can be `public`, `usgov` or `china`. Appliances in AWS or Google Cloud are checked by their address, without the cloud side. Scale sets and Virtual WAN appliances aren't read yet.
- **CVEs:** the first check of a network device downloads the whole CVE list once, about 300 MB. The list knows no Meraki and little about Arista and Check Point. Read the maker's page for those. Can't check a make? Name it under **Makes to leave out**, and the report says so.
- `gates.json` from an earlier version keeps working. Network devices then get the standard network gates.

## All your systems at once

Every system you check goes on a list by itself. **Dashboard** shows that list in charts: how many are ready, where the problems are, which gates fail most, and how it went over the last weeks. Click a bar to see the systems behind it, click a system to see what's wrong and how to fix it.

- **Blocks** are groups you name, such as Web servers or Branch office. Mark systems in the list and press **Put in a block**, or give the names a pattern under `[blocks]` in `settings.ini`.
- **One list for a team:** set `systems_folder` in `settings.ini` to a share. Otherwise it's the `systems` folder beside the tool. `keep_systems = no` turns it off, `--no-save` skips one run.
- **Checked before this version, or by Group Policy?** `--add-reports FOLDER`, or **Import reports**, puts saved checks on the list: the `history` folder, or the share with the reports.
- A system that can't be reached any more shows up as "Couldn't be checked", not as passed. Simulations stay off the list.
- Two systems with the same name but different addresses are two systems. One that you reach by name one day and by IP address the next can show up twice. Remove the one you don't need, or use `--forget NAME`.
- **It's confidential.** The list and its reports say what's wrong with every system. Nothing is sent anywhere, so who can read them is up to where you put them.

**Export reports** or `--export FOLDER` writes four files. Add `--force` to replace the ones from last time, for example in a daily task.

| File | For |
|---|---|
| `dashboard.html` | People. The charts and the list on one page that works without internet |
| `systems.csv` | Other tools. One line per system: `status` (`passed`, `warnings`, `blocked`, `unreached`), `system`, `address`, `block`, `os`, `role`, `checked`, `days_old`, `old`, `blocked_count`, `warning_count`, `blocked`, `warnings`, `first_checked`, `last_passed`, `reached_over`, `error` |
| `findings.csv` | Ticket systems. One line per problem: `system`, `address`, `severity`, `gate_id`, `gate`, `finding`, `details`, `fix`, `checked` |
| `systems.md` | Wikis and chat. The same as Markdown, with the steps to fix each problem |

The CSV files are UTF-8 with a byte order mark, so Excel opens them right. Columns are only added, never renamed. `--systems --json -` gives the list as JSON. `--max-age 30` marks checks older than 30 days as old. Exit code: 0 when every system passed, 1 when not.

## Good to know

- Windows programs and network devices are compared with a CVE list from nvd.nist.gov and www.cisa.gov. The comparing happens on your computer; what you run isn't sent anywhere. Linux uses the distribution's own advisories.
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
| `system`, `os`, `role`, `time`, `via` | Which system, workstation, server or network, when, and how it was reached (empty = on the spot) |
| `blocked`, `warned` | Names of the gates |
| `gates` | Every gate with a stable `id`, `status` (`pass`, `warning`, `red`, `na`), `summary` and `findings` with `fix` steps and `links` |
| `error` | Only with `status` `error`: why it couldn't run |

## Before you rely on it

This is an early version. It was tested on Windows 11 and Ubuntu, and against made-up systems for the rest. `REAL-TEST.md` is the checklist for trying it on your own test machines.

CrowdStrike, Falcon, Tanium, Cribl, Cloudflare, Zscaler, Cisco, Azure and the other product names belong to their owners. This tool isn't made, endorsed or supported by them.
