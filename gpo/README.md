# Group Policy deployment

One tool share, one policy, one report share. Nothing is installed on the computers.

## 1. Two shares

| Share | What is in it | Who needs what (share and folder rights) |
|---|---|---|
| `\\server\Tools$` | The unzipped `SystemReadiness` folder | **Domain Computers**: Read |
| `\\server\ReadinessReports` | The reports | **Domain Computers**: add files, not read. You: Modify |

> [!NOTE]
> The task runs as SYSTEM, which authenticates to shares as the computer account. Grant Domain Computers, not Domain Users.

Reports enumerate each computer's weaknesses, so computers can add reports but not read them. Set these permissions on the report folder:

```
icacls D:\ReadinessReports /inheritance:r
icacls D:\ReadinessReports /grant "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "YOURDOMAIN\Readiness Admins:(OI)(CI)M"
icacls D:\ReadinessReports /grant "YOURDOMAIN\Domain Computers:(WD,RA,S,X)" "CREATOR OWNER:(OI)(CI)(IO)M"
```

Replace YOURDOMAIN and the group name.

## 2. settings.ini

In the `SystemReadiness` folder on the share:

```
[output]
folder = \\server\ReadinessReports
formats = base64, json

[run]
download_cves = no
max_delay_minutes = 60

[answers]
cloudflare.facing = no

[answers WEB*]
cloudflare.facing = yes
cloudflare.done = yes
cloudflare.host = www.example.com
cloudflare.online = yes
```

`download_cves = no` prevents every computer from downloading the same list. Schedule **one** computer with write access to the tool share to update it daily:

```
"\\server\Tools$\SystemReadiness\runtime\python.exe" -E -s -B "\\server\Tools$\SystemReadiness\tools\readiness.py" --update-cves
```

> [!NOTE]
> Without this task, the Known CVEs gate turns red after 7 days.

## 3. The policy

Group Policy Management, new policy, Edit, then **Computer Configuration, Preferences, Control Panel Settings, Scheduled Tasks**.

**From XML:** set your server name in `ScheduledTask.xml`, copy its contents and paste them into the empty task list. Verify every tab.

**Manually:** New, **Scheduled Task (At least Windows 7)**, then:

| Tab | Setting |
|---|---|
| General | Action: Update. Name: System Readiness. Account: `NT AUTHORITY\System`. Run with highest privileges |
| Triggers | Daily, 9:00 |
| Actions | Start a program: `\\server\Tools$\SystemReadiness\Scheduled Run.cmd` |
| Conditions | Start only if the network is available. Clear the battery option |
| Settings | Run as soon as possible after a missed start. Stop after 4 hours |

Link the policy to a test OU first. Run `gpupdate /force` on one computer and start the task manually in Task Scheduler.

**Startup script alternative:** point it at the same file and set `min_hours_between = 20` in `settings.ini` so that restarts do not repeat the check.

## 4. Collect the reports

```
runtime\python.exe tools\readiness.py --collect \\server\ReadinessReports --to C:\Reports --max-age 7 --expected computers.txt
```

This writes `overview.html` and `overview.csv`, worst first. `computers.txt` lists the expected names, one per line; computers that never reported appear at the top. To generate it:

```
Get-ADComputer -Filter 'Enabled -eq $true' | Select-Object -ExpandProperty Name | Set-Content computers.txt
```

For charts, import the reports into the system list and export the dashboard:

```
runtime\python.exe tools\readiness.py --add-reports \\server\ReadinessReports --export C:\Reports --force
```

`dashboard.html` charts all systems; `systems.csv`, `findings.csv` and `systems.md` are for other tools. The same list is under **Dashboard** in the window. Restrict access to `C:\Reports` and the list: they enumerate every computer's weaknesses.

To review one computer: **Past checks**, then **Folder**.

## Troubleshooting: no reports

- On the computer, check `C:\ProgramData\SystemReadiness`. `last.json` holds the last result or failure reason. Undelivered reports are queued in `waiting` and sent on the next run.
- `Last Run Result` in Task Scheduler: 0 passed, 1 blocked, 2 could not run. 1 means blocked, not a task failure.
- Errors from SYSTEM runs are logged in SYSTEM's profile. Set `log_folder = C:\ProgramData\SystemReadiness\logs` for an accessible location.

## Linux

The same `settings.ini` works there. In root's crontab:

```
0 9 * * * /opt/system-readiness/system-readiness.sh --scheduled
```

Set `folder` to a mounted share. The last result is in `/var/lib/system-readiness/last.json`.
