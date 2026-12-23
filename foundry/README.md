# System Readiness for Falcon Foundry

A Foundry app that brings readiness results into Falcon Fusion SOAR. It was built from CrowdStrike's published samples and has not run in a Falcon tenant. Start with `foundry apps validate`, which requires a tenant sign-in.

## Contents

| Part | What it does |
|---|---|
| Action **readiness_windows**, **readiness_linux** | Two actions for any Fusion workflow in your tenant. `start` runs the checks in the background, `read` returns the last result as separate fields |
| Workflow **System Readiness Start Checks** | On demand: starts the checks on one host |
| Workflow **System Readiness Read Result** | On demand: status, what blocks, warnings and the fix steps of one host |
| Workflow **System Readiness Daily Sweep** | On a schedule: reads the result of every online host in the groups you pick and writes it to LogScale, ready for a query, a dashboard or an alert |

The fields of `read`: `status` (passed, blocked, error, missing, untrusted), `passed`, `system`, `os`, `checked_at`, `age_hours`, `blocked_count`, `warning_count`, `blocked`, `warnings`, `fix`, `report`.

Custom workflows can use these actions: trigger on a new host, `read`, test `passed` is false, then email `fix` or open a ticket.

**Limitations**

- It works over Real Time Response, so it only reaches hosts with a working Falcon sensor. Hosts that fail the CrowdStrike gate never appear; find them in the Group Policy reports with `--collect` and `--expected`.
- `start` returns immediately and the checks take minutes. Read the result in a later workflow, or schedule the checks and only `read` here (preferred for many hosts).

## Requirements

- A subscription with Real Time Response, and a response policy that allows custom scripts from apps.
- Roles: Falcon Administrator or App Developer, Real Time Responder - Administrator, and Workflow Author.
- The Foundry CLI, 2.1.3 or later, signed in with `foundry login`.
- The System Readiness folder on each host or on a share. Real Time Response runs as SYSTEM, so on a share the **computer accounts** need read access.

## Deployment

```
cd foundry/app
foundry apps validate --no-prompt
foundry apps deploy --no-prompt --change-type Major --change-log "First version"
foundry apps list-deployments
foundry apps release --change-type Major --deployment-id <id> --notes "First version of System Readiness" --no-prompt
```

Then install it from the App catalog.

> [!NOTE]
> Deployment writes IDs into `manifest.yml`. Keep that file, or the next deploy fails because the name is taken. Do not commit it to a shared repository with tenant IDs in it.

If validation rejects the manifest, generate one with the CLI: `foundry apps create` in an empty folder, then `foundry rtr-scripts create` and `foundry workflows create --spec` with the files from here.

```
foundry rtr-scripts create --name readiness_windows --platform Windows --description "Starts the readiness checks or reads the last result" --wf-expose --wf-app-only-action=false --wf-input-schema input_schema.json --wf-output-schema output_schema.json --no-prompt
```

## Tenant validation checklist

- [ ] `foundry apps validate` passes.
- [ ] `foundry rtr-scripts run --script-name readiness_windows --hostname <test host> -p action=read --no-prompt` returns one JSON line. Before the first run the status is `missing`.
- [ ] Start Checks on a Windows test host says `started`. After ten minutes Read Result returns a result, confirming the checks continue after the RTR session ends.
- [ ] The same on a Linux test host.
- [ ] A host with a missing agent reads `blocked`, with `fix` filled in.
- [ ] The Daily Sweep, on one small host group, writes a line per host to LogScale.
- [ ] Both actions show up when you build a workflow of your own.
