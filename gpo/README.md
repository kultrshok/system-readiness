# Run it everywhere with Group Policy

One folder on a share, one policy, one place where the reports land. Nothing gets installed on the computers.

## 1. Two shares

| Share | What's in it | Who needs what (share and folder rights) |
|---|---|---|
| `\\server\Tools$` | The unzipped `SystemReadiness` folder | **Domain Computers**: Read |
| `\\server\ReadinessReports` | The reports | **Domain Computers**: add files, not read. You: Modify |

The task runs as SYSTEM. On a share, SYSTEM shows up as the computer's own account. That's why it's Domain Computers and not Domain Users.

A report lists what's wrong with a computer. So computers may add theirs, but not read the others. Set these on the report folder:

```
icacls D:\ReadinessReports /inheritance:r
icacls D:\ReadinessReports /grant "Administrators:(OI)(CI)F" "SYSTEM:(OI)(CI)F" "YOURDOMAIN\Readiness Admins:(OI)(CI)M"
icacls D:\ReadinessReports /grant "YOURDOMAIN\Domain Computers:(WD,RA,S,X)" "CREATOR OWNER:(OI)(CI)(IO)M"
```

Replace YOURDOMAIN and the group with your own.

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

`download_cves = no` keeps a thousand computers from downloading the same list. Let **one** computer that can write to the tools share do it every day:

```
"\\server\Tools$\SystemReadiness\runtime\python.exe" -E -s -B "\\server\Tools$\SystemReadiness\tools\readiness.py" --update-cves
```

Skip this and the Known CVEs gate turns red after 7 days. On purpose: an old list misses new holes.

## 3. The policy

Group Policy Management, new policy, Edit, then **Computer Configuration, Preferences, Control Panel Settings, Scheduled Tasks**.

**The quick way:** put your own server name in `ScheduledTask.xml`, open it in Notepad, copy everything and paste it into the empty list. Check every tab afterwards.

**By hand:** New, **Scheduled Task (At least Windows 7)**, then:

| Tab | Setting |
|---|---|
| General | Action: Update. Name: System Readiness. Account: `NT AUTHORITY\System`. Run with highest privileges |
| Triggers | Daily, 9:00 |
| Actions | Start a program: `\\server\Tools$\SystemReadiness\Scheduled Run.cmd` |
| Conditions | Start only if the network is available. Untick the battery box |
| Settings | Run as soon as possible after a missed start. Stop after 4 hours |

Link the policy to a small test OU first. Then run `gpupdate /force` on one computer and start the task by hand in Task Scheduler.

**Rather a startup script?** Point it at the same file, with `min_hours_between = 20` in `settings.ini`, so a restart doesn't check again.

## 4. Pull the reports

```
runtime\python.exe tools\readiness.py --collect \\server\ReadinessReports --to C:\Reports --max-age 7 --expected computers.txt
```

You get `overview.html` to read and `overview.csv` for a spreadsheet, worst first. `computers.txt` holds the names you expect, one per line. The ones that never reported show up at the top, and those are the ones to worry about. To make that file:

```
Get-ADComputer -Filter 'Enabled -eq $true' | Select-Object -ExpandProperty Name | Set-Content computers.txt
```

Rather have charts? Add the reports to the list and open the dashboard page:

```
runtime\python.exe tools\readiness.py --add-reports \\server\ReadinessReports --export C:\Reports --force
```

`dashboard.html` shows them all in charts, `systems.csv`, `findings.csv` and `systems.md` are for other tools. The same list is under **Dashboard** in the window. It says what's wrong with every computer, so keep `C:\Reports` and the list to the people who need them.

Want to look at one computer? In the window: **Past checks**, **Open folder**.

## If nothing arrives

- On the computer, look in `C:\ProgramData\SystemReadiness`. `last.json` has the last result or the reason it failed. Reports that couldn't be delivered wait in `waiting` and go out with the next run.
- `Last Run Result` in Task Scheduler: 0 passed, 1 blocked, 2 couldn't run. 1 isn't an error, it's the answer.
- Errors of a SYSTEM run land in SYSTEM's own profile. Set `log_folder = C:\ProgramData\SystemReadiness\logs` to keep them where you can find them.

## Linux

The same `settings.ini` works there. In root's crontab:

```
0 9 * * * /opt/system-readiness/system-readiness.sh --scheduled
```

Set `folder` to a mounted share. The last result is in `/var/lib/system-readiness/last.json`.
