# System Readiness

Reads the readiness result of a host, or starts its checks, from Falcon Fusion SOAR.

**Requirements:** the System Readiness tool on the hosts or on a share they can read, and a response policy that allows Real Time Response scripts.

1. Run **System Readiness Start Checks** with a host ID and the folder of the tool.
2. Wait about ten minutes.
3. Run **System Readiness Read Result** with the same host ID.

For many hosts, run the tool with `--scheduled` through Group Policy or a scheduled task, and enable **System Readiness Daily Sweep** for the target host groups.

`status` is passed, blocked, error, missing (no run finished yet) or untrusted (the result was not written by the system account).
