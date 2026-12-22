# System Readiness for Falcon Foundry

A small Foundry app that brings the readiness results into Falcon Fusion SOAR. It was built from CrowdStrike's published samples and has never run in a Falcon tenant. `foundry apps validate` needs a tenant sign-in, so that's your first step.

## What's in it

| Part | What it does |
|---|---|
| Action **readiness_windows**, **readiness_linux** | Two actions for any Fusion workflow in your tenant. `start` runs the checks in the background, `read` returns the last result as separate fields |
| Workflow **System Readiness Start Checks** | On demand: starts the checks on one host |
| Workflow **System Readiness Read Result** | On demand: status, what blocks, warnings and the fix steps of one host |
| Workflow **System Readiness Daily Sweep** | On a schedule: reads the result of every online host in the groups you pick and writes it to LogScale, ready for a query, a dashboard or an alert |

The fields of `read`: `status` (passed, blocked, error, missing, untrusted), `passed`, `system`, `os`, `checked_at`, `age_hours`, `blocked_count`, `warning_count`, `blocked`, `warnings`, `fix`, `report`.

Build your own on top: trigger on a new host, `read`, condition `passed` is false, then send `fix` by email or open a ticket.

**Two things to know**

- It works over Real Time Response, so it only reaches hosts with a working Falcon sensor. A host that fails the CrowdStrike gate never shows up here. Those come from the Group Policy reports: use `--collect` with `--expected`.
- `start` returns at once and the checks take minutes. Read the result in a later workflow, or run the checks by schedule and only `read` here. That second way is the better one for many hosts.

## Before you start

- A subscription with Real Time Response, and a response policy that allows custom scripts from apps.
- Roles: Falcon Administrator or App Developer, Real Time Responder - Administrator, and Workflow Author.
- The Foundry CLI, 2.1.3 or later, signed in with `foundry login`.
- The System Readiness folder on each host or on a share. Real Time Response runs as SYSTEM, so on a share the **computer accounts** need read access.

## Put it in your tenant

```
cd foundry/app
foundry apps validate --no-prompt
foundry apps deploy --no-prompt --change-type Major --change-log "First version"
foundry apps list-deployments
foundry apps release --change-type Major --deployment-id <id> --notes "First version of System Readiness" --no-prompt
```

Then install it from the App catalog. The deploy writes ids into `manifest.yml`. Keep that file, or the next deploy fails because the name is taken. Don't commit it to a shared repo with your tenant's ids in it.

If validate rejects the manifest, let the CLI write one: `foundry apps create` in an empty folder, then `foundry rtr-scripts create` and `foundry workflows create --spec` with the files from here.

```
foundry rtr-scripts create --name readiness_windows --platform Windows --description "Starts the readiness checks or reads the last result" --wf-expose --wf-app-only-action=false --wf-input-schema input_schema.json --wf-output-schema output_schema.json --no-prompt
```

## Checklist in the tenant

- [ ] `foundry apps validate` passes.
- [ ] `foundry rtr-scripts run --script-name readiness_windows --hostname <test host> -p action=read --no-prompt` answers with one JSON line. Before the first run its status is `missing`.
- [ ] Start Checks on a Windows test host says `started`. Ten minutes later Read Result shows a real result. This also proves that the checks keep running after the RTR session ends.
- [ ] The same on a Linux test host.
- [ ] A host with a missing agent reads `blocked`, with `fix` filled in.
- [ ] The Daily Sweep, on one small host group, writes a line per host to LogScale.
- [ ] Both actions show up when you build a workflow of your own.
