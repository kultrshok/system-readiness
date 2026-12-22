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

## 8. The dashboard

- [ ] Check two or three systems. All of them are on the dashboard, with the right result.
- [ ] Switch one off and check it again: it says "Couldn't be checked", not passed.
- [ ] Import reports with your old `history` folder: the numbers fit what you know.
- [ ] Set `systems_folder` to a share and check from two computers. Both see the same list, and people who shouldn't see it can't open the folder.
- [ ] Put a few systems in a block, then click that block.
- [ ] Export reports. `dashboard.html` opens in your browser, and your other tools read the CSV and Markdown files.
- [ ] With hundreds of systems on a share: note how long the dashboard takes to open.

## 9. Network devices

Every make was built from the maker's documentation and made-up answers. None was ever a real device. SSH was tried against a real SSH server with a made-up switch behind it, SNMP against a real SNMP agent, the APIs against a small web server. Start with a lab device and an account that can only look.

For each make you have:

- [ ] The name, version and model at the top are right.
- [ ] A device you know is good passes, apart from the approved version, which you fill in first.
- [ ] A gate that says "couldn't be read" or "answered in a form this tool doesn't know": note the make, version and command. That's a bug to fix, not a problem on the device.
- [ ] Break something on a lab device and see it go red: turn on telnet, take away the log server, change a setting without saving, pull one power cord.
- [ ] The device's own log shows only show and get commands, and its configuration didn't change.

| Make | What to look at closely | Done |
|---|---|---|
| Cisco IOS, IOS XE | A switch on its own must not ask for a partner. A stack with one member down must be red | [ ] |
| Cisco NX-OS, IOS XR, ASA | NX-OS over the API and over SSH give the same result. ASA in multiple context mode | [ ] |
| Juniper | A setting that comes from a group counts, a deactivated one doesn't | [ ] |
| Arista | Over SSH the account has to start in enable mode (`#`) | [ ] |
| Palo Alto | A firewall managed by Panorama. Unsaved means not committed | [ ] |
| Fortinet | With and without virtual domains. API: the clock and the sensors | [ ] |
| Aruba | AOS-CX with VSX. AOS-S: "show running-config status" and "show ntp status" | [ ] |
| Check Point | "show ntp current" and "show config-state". The account's shell has to be clish | [ ] |
| F5 | Signing in with a remote account. The clock with an administrator account | [ ] |
| Meraki | Firmware version, SNMP and SAML | [ ] |

- [ ] From Windows: SSH asks for the password in its own window and the checks go on after it.
- [ ] A wrong password, a wrong API key and a blocked port each give a clear message.
- [ ] An unknown certificate: the fingerprint matches what the device shows. No doesn't sign in.
- [ ] An old device with old encryption: the message tells you what to add to your ssh settings.
- [ ] Compare Known CVEs for two devices with the maker's own page. The CVE list can lag behind it.
- [ ] `--devices devices.ini` with one device switched off: the rest is checked, that one is named, exit code 2.

## 10. Azure

Built from Microsoft's documentation and made-up answers, never tried in a subscription.

- [ ] Sign in with `az login`, then with an app registration that only has the Reader role. Both work.
- [ ] `--find-azure` finds every appliance, firewall and gateway you know of.
- [ ] A test machine with SSH open to Any is red. Limit the source to one address and it turns green. Try it through a load balancer rule too.
- [ ] A stopped appliance is red.
- [ ] An appliance without a route to it gets a warning, one with IP forwarding off is red.
- [ ] Azure Firewall, VPN gateway and Application Gateway: logs and protection match the portal.
- [ ] Take the Reader role away from the network's resource group: the gates turn red, not green.

## 11. Cloudflare

- [ ] A public host name behind Cloudflare is confirmed.
- [ ] A name that points straight at a server is red.
- [ ] A system with a Cloudflare tunnel is confirmed without a host name.

## 12. Known CVEs

- [ ] Read the "not in the CVE list" warning on an everyday computer. For programs you use everywhere, add a line to `tools/software_map.json`.
- [ ] Compare one machine with your vulnerability scanner. Differences are worth a look on both sides.
- [ ] Update CVE list works through your proxy. If not, use Load CVE list.
