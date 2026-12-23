# System Readiness 1.0.0

Evaluates a Windows or Linux system, network device or cloud appliance against a set of gates, reports each failure with remediation steps, and issues a PDF certificate when no gate is red.

Self-contained: no installation, no administrator rights, no dependencies. Read only on the target.

Full manual: `User Guide.pdf`.

## Contents

- [Quick start](#quick-start)
- [Standard gates](#standard-gates)
- [Network devices and Azure](#network-devices-and-azure)
- [System list and reports](#system-list-and-reports)
- [Unattended operation and data](#unattended-operation-and-data)
- [JSON result](#json-result)
- [Test status](#test-status)

## Quick start

Windows: extract the zip and run `System Readiness.cmd`.

Linux shell (opens the window on a desktop, runs in the terminal otherwise):

```sh
./system-readiness.sh
```

Test mode, Windows: `Try a Simulation.cmd`. Linux shell:

```sh
./system-readiness.sh --simulate tests/scenarios/amazon-blocked.json
```

Remote system (SSH for Linux, PowerShell remoting for Windows), Command Prompt:

```bat
"System Readiness.cmd" --remote <host> --user <name>
```

Network device, Command Prompt:

```bat
"System Readiness.cmd" --device <host> --kind <kind> --user <name>
```

All network devices listed in `devices.ini` (start from `devices.example.ini`):

```bat
"System Readiness.cmd" --devices devices.ini
```

Azure discovery:

```bat
"System Readiness.cmd" --find-azure azure-devices.ini
```

System list:

```bat
"System Readiness.cmd" --systems
```

The tool also runs from a share or removable drive, and several computers can use one copy at once. Group Policy deployment: `gpo/README.md`. Falcon Fusion SOAR: the Foundry app, `foundry/README.md` in the source or its own download.

## Standard gates

A draft set built on common tools. Every gate can be changed, disabled or removed, and you can add your own.

| Gate | If it fails |
|---|---|
| CrowdStrike agent installed and running | Red |
| System updates installed, no restart pending, release still supported | Red |
| No known CVEs in installed software | Red |
| Cloudflare in front of internet facing servers | Red |
| Zscaler agent installed | Red |
| Tanium agent installed | Red |
| Cribl agent installed | Warning |

Red blocks the certificate. A warning is printed on it. A gate that cannot be evaluated is red. A stopped Zscaler, Tanium or Cribl agent is a warning; a stopped CrowdStrike sensor is red.

Workstation or server role is detected automatically: from Windows itself, or on Linux from the edition, hardware type and default boot target. When in doubt the role is server, which receives more checks.

Edit gates in **Edit gates** or `gates.json`. Gate types: agent or service, program or package, file or folder, network port, registry value, question.

> [!NOTE]
> An existing `gates.json` does not pick up new standard gates after an upgrade. Add them by hand, or use **Back to the standard gates**, which discards your changes.

## Network devices and Azure

| Make | API | SSH |
|---|---|---|
| Cisco IOS, IOS XE, IOS XR, ASA | | yes |
| Cisco NX-OS, Arista EOS, Palo Alto PAN-OS, Fortinet FortiOS | yes | yes |
| Juniper Junos, Aruba AOS-CX and AOS-S, Check Point Gaia | | yes |
| F5 BIG-IP, Cisco Meraki | yes | |
| Other | SNMP only: version and ports | |

SNMP (v2c, or v3 with SHA and AES-128) supplements every make except Meraki. On its own most gates stay red.

| Gate | If it fails |
|---|---|
| At or above the approved version (set under **Edit gates**) | Warning |
| No known CVEs | Red |
| Clock synchronized | Red |
| Remote logging configured | Red |
| No telnet, plain HTTP or default SNMP community. SNMP v2c with a custom community is a warning | Red |
| Central authentication | Warning |
| Configuration saved | Red |
| Hardware healthy. High load is a warning | Red |
| Failover partner ready, where one exists | Red |
| Azure: running and healthy | Red |
| Azure: management ports not open to the internet | Red |
| Azure: IP forwarding on and routes lead to the appliance | Red |
| Azure: survives the loss of one machine or zone | Warning |
| Azure Firewall, VPN gateway, Application Gateway: logs retained | Red |
| Azure Firewall, VPN gateway, Application Gateway: protection enabled | Red |

- **Access:** show and get commands and GET requests only. F5 answers the clock query through its `util/bash` endpoint, and FortiGates with virtual domains require `config global` before settings are visible.
- **Account:** full view of the configuration, no change rights. F5 requires an administrator for the clock query.
- **Secrets:** SSH prompts for its own. API keys and SNMP passwords come from environment variables or a prompt and stay in memory. Variable names are in `devices.example.ini`.
- **Certificates:** device certificates are usually self-signed. The tool shows the fingerprint and sends nothing until it is confirmed.
- **Azure:** `az login`, or an app registration in `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and `AZURE_CLIENT_SECRET`, with the Reader role. `AZURE_CLOUD` is `public`, `usgov` or `china`. AWS and Google Cloud appliances are checked by address only. Scale sets and Virtual WAN appliances are not read.

> [!NOTE]
> The first network device check downloads the full CVE list, about 300 MB. CVE coverage is absent for Meraki and limited for Arista and Check Point; review vendor advisories. A make that cannot be checked can be listed under **Makes to leave out**, and the report states it.

## System list and reports

Every checked system is added to a list. **Dashboard** charts readiness, problem distribution, most frequent failing gates and the trend over recent weeks.

- **Blocks:** named groups. Assign with **Put in a block**, or by name pattern under `[blocks]` in `settings.ini`.
- **Shared list:** set `systems_folder` in `settings.ini` to a share. Default is the `systems` folder beside the tool. `keep_systems = no` disables the list; `--no-save` skips one run.
- **Import:** `--add-reports <folder>` or **Import reports** adds saved checks from `history` or a report share.
- An unreachable system shows as "Couldn't be checked", not passed. Simulations are excluded.
- One host reached by name and by IP address can appear twice. Remove the extra entry or use `--forget <name>`.

Export with **Export reports**, or from Command Prompt:

```bat
"System Readiness.cmd" --export <folder> --force
```

`--force` replaces existing files.

| File | Contents |
|---|---|
| `dashboard.html` | Charts and list on one offline web page |
| `systems.csv` | One row per system: `status` (`passed`, `warnings`, `blocked`, `unreached`), `system`, `address`, `block`, `os`, `role`, `checked`, `days_old`, `old`, `blocked_count`, `warning_count`, `blocked`, `warnings`, `first_checked`, `last_passed`, `reached_over`, `error` |
| `findings.csv` | One row per finding: `system`, `address`, `severity`, `gate_id`, `gate`, `finding`, `details`, `fix`, `checked` |
| `systems.md` | The same in Markdown, with fix steps |

CSV files are UTF-8 with BOM. Columns are only added, never renamed. `--systems --json -` returns the list as JSON. `--max-age <days>` marks older checks as old. Exit code 0 when every system passed, 1 otherwise.

> [!NOTE]
> The list and reports enumerate each system's weaknesses. The tool transmits them nowhere; access is governed by where you store them.

## Unattended operation and data

- `settings.ini` controls outputs and unattended runs (`--scheduled`).
- Windows software and network devices are matched locally against data from nvd.nist.gov and www.cisa.gov. Linux uses the distribution's advisories. The inventory is not transmitted.
- Offline systems: copy `data/cve.db` from a connected system and use **Load CVE list**.
- Scripting: `--json -` outputs JSON only, `--cli` text. Exit codes: 0 passed, 1 blocked, 2 could not run. `--help` lists all options.
- Report overview: `--collect <folder> --to <folder> --expected <file>`.
- Errors: `%APPDATA%\SystemReadiness\logs\errors.log` or `~/.config/SystemReadiness/logs/errors.log`.

> [!NOTE]
> Every run is stored in `history/` as base64, which is not encryption. Anyone with the string can read the findings.

## JSON result

`--json <file>`, `--json -`, or `json` under `formats` in `settings.ini`. `format` is `system-readiness-result`, `version` 1. Fields are only added within a version.

| Field | Contents |
|---|---|
| `status` | `passed`, `blocked` or `error` |
| `exit_code` | 0, 1 or 2 |
| `system`, `os`, `role`, `time`, `via` | Target; role is workstation, server or network; `via` is empty for a local check |
| `blocked`, `warned` | Gate names |
| `gates` | Every gate with a stable `id`, `status` (`pass`, `warning`, `red`, `na`), `summary` and `findings` with `fix` steps and `links` |
| `error` | Reason, when `status` is `error` |

## Test status

Tested on Windows 11 and Ubuntu, and against simulated systems for the rest. Work through `REAL-TEST.md` on test targets before relying on it.

This product uses data from the NVD API but is not endorsed or certified by the NVD. CrowdStrike, Falcon, Tanium, Cribl, Cloudflare, Zscaler, Cisco, Azure and other product names belong to their owners. This tool is not made, endorsed or supported by them.

MIT license. See `LICENSE` and `THIRD-PARTY-NOTICES.md`.
