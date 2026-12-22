# Real-machine checklist

The tool was built against made-up systems. Work through this on test machines before anyone relies on a certificate. Write down what you see next to each line.

## 1. Every machine

- [ ] `Run Tests.cmd` or `./run-tests.sh` ends with OK. No network is used.
- [ ] The tool opens from a normal account, without an admin prompt.
- [ ] The name and operating system at the top are right.
- [ ] A run ends, a file appears in `history`, and Past checks opens it.

## 2. Known good and known bad

This matters most. A gate that never goes red is worse than no gate.

- [ ] A machine you know is good passes.
- [ ] A machine without the CrowdStrike sensor is red. Same for Tanium. A machine without Cribl gets a warning.
- [ ] A machine with an old browser or 7-Zip is red on Known CVEs and names a version that fixes it.
- [ ] A machine with updates waiting is red, and turns green after updating and restarting.

## 3. Agents

- [ ] Windows: `sc query csagent` and `sc query CSFalconService` match what the tool says.
- [ ] Linux as a normal user, then with sudo: the CrowdStrike result makes sense both times.
- [ ] Zscaler is found on Windows (service `ZSATunnel`) and Linux (service `zstunnel`). The names come from public scripts and guides, not from a real installation. Different on yours? Change them under Edit gates.
- [ ] Zscaler switched off or signed out: decide whether the result is what you want.
- [ ] Tanium and Cribl are found where your installers put them, if you use them. Other tools, service names or folders? Change them under Edit gates.

## 4. Workstation or server

The kind stands behind the operating system at the top of the window.

- [ ] A Windows laptop or desktop says workstation, and nobody is asked about Cloudflare.
- [ ] A Windows server says server, and Cloudflare is checked.
- [ ] A Linux server says server, with and without a desktop installed. Look closely at servers in a tower case that start with a desktop: the tool calls those workstations.
- [ ] A Linux laptop says workstation. A virtual Linux desktop says server, so it still gets the Cloudflare question.

## 5. Windows updates

- [ ] The waiting updates match Settings, Windows Update.
- [ ] A machine managed by WSUS, Intune or Configuration Manager gives a sensible answer. The tool asks the source the machine is set to use, so an update nobody approved there may not show.
- [ ] A machine with Constrained Language Mode or application control: the tool runs, or fails with a clear message. It must not pass.

## 6. Linux updates

The output of dnf, yum and zypper was only simulated. Compare each distribution with its own command:

| Distribution | Compare with | Done |
|---|---|---|
| Red Hat, Rocky, Alma 8 to 10 | `dnf updateinfo list --security` | [ ] |
| Red Hat 7 | `yum updateinfo list security` | [ ] |
| Debian, Ubuntu | `apt-get -s dist-upgrade` | [ ] |
| Amazon Linux 2023 | `dnf --releasever=latest updateinfo list --security` | [ ] |
| Amazon Linux 2 | `yum updateinfo list security` | [ ] |
| SUSE | `zypper list-patches --category security` | [ ] |

- [ ] A Red Hat system with no subscription does not pass.
- [ ] The arm64 download starts on an ARM server. It was never started before release.

## 7. Another system, a share, Group Policy

PowerShell remoting was never tried against a second Windows computer. SSH was tried against one Ubuntu server.

- [ ] A Linux system by name and by IP address gives the same result as running the tool on it.
- [ ] A Windows system by name, as a domain admin, gives the same result as running the tool on it. Look closely at System updates: Windows can refuse that question from outside, and then the gate has to be red, not green.
- [ ] A Windows system by IP address: works, or explains what to do.
- [ ] A wrong password gives a clear message.
- [ ] Two computers run the tool from one share at the same time.
- [ ] The GPO steps in `gpo/README.md` on a test OU: a report arrives, and the report folder can't be read from an ordinary computer.
- [ ] `ScheduledTask.xml` pastes into the policy editor. It was written from the known format and never pasted. If it doesn't, use the steps by hand.
- [ ] `--collect` with `--expected` lists a computer that never reported.
- [ ] CrowdStrike Fusion: the checklist in `foundry/README.md`.

## 8. Cloudflare

- [ ] A public host name behind Cloudflare is confirmed.
- [ ] A name that points straight at a server is red.
- [ ] A system with a Cloudflare tunnel is confirmed without a host name.

## 9. Known CVEs

- [ ] Read the "not in the CVE list" warning on an everyday computer. For programs you use everywhere, add a line to `tools/software_map.json`.
- [ ] Compare one machine with your vulnerability scanner. Differences are worth a look on both sides.
- [ ] Update CVE list works through your proxy. If not, use Load CVE list.
