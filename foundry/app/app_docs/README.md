# System Readiness

Reads the readiness result of a host, or starts its checks, from Falcon Fusion SOAR.

**You need** the System Readiness tool on the hosts or on a share they can read, and a response policy that allows Real Time Response scripts.

1. Run **System Readiness Start Checks** with a host ID and the folder of the tool.
2. Wait about ten minutes.
3. Run **System Readiness Read Result** with the same host ID.

For many hosts, let Group Policy or a scheduled task run the tool with `--scheduled`, and turn on **System Readiness Daily Sweep** for the host groups you want in LogScale.

`status` is passed, blocked, error, missing (no run finished yet) or untrusted (the result wasn't written by the system account).
