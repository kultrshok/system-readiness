# Real system test checklist

The tool was built against simulated systems. Complete this checklist on test targets before relying on a certificate. Record the observed result beside each item.

## 1. All systems

- [ ] `Run Tests.cmd` or `./run-tests.sh` ends with OK. No network is used.
- [ ] The tool opens from a standard account without an elevation prompt.
- [ ] The system name and operating system shown are correct.
- [ ] A run completes, a file appears in `history`, and **Past checks** opens it.

## 2. Known good and known bad

A gate that never turns red is worse than no gate.

- [ ] A known good system passes.
- [ ] A system without the CrowdStrike sensor is red. Same for Tanium. A system without Cribl shows a warning.
- [ ] A system with an outdated browser or 7-Zip is red on Known CVEs and names a fixed version.
- [ ] A system with pending updates is red, and passes after updating and restarting.

## 3. Agents

- [ ] Windows: `sc query csagent` and `sc query CSFalconService` match the reported result.
- [ ] Linux, as a standard user and with sudo: the CrowdStrike result is correct in both cases.
- [ ] Zscaler is detected on Windows (service `ZSATunnel`) and Linux (service `zstunnel`). The names come from public scripts and guides, not from a real installation. If yours differ, change them under **Edit gates**.
- [ ] Zscaler disabled or signed out: confirm the result is as intended.
- [ ] Tanium and Cribl are detected where your installers place them. For other tools, service names or folders, change them under **Edit gates**.

## 4. Workstation or server

The role is shown after the operating system at the top of the window.

- [ ] A Windows laptop or desktop shows workstation, and the Cloudflare question is not asked.
- [ ] A Windows server shows server, and Cloudflare is checked.
- [ ] A Linux server shows server, with and without a desktop installed. Verify tower-chassis servers that boot to a desktop: the tool classes these as workstations.
- [ ] A Linux laptop shows workstation. A virtual Linux desktop shows server and still gets the Cloudflare question.

## 5. Windows updates

- [ ] Pending updates match Settings, Windows Update.
- [ ] A system managed by WSUS, Intune or Configuration Manager returns a correct result. The tool queries the configured update source, so updates not approved there may not appear.
- [ ] A system with Constrained Language Mode or application control runs the tool or fails with a clear message. It must not pass.

## 6. Linux updates

dnf, yum and zypper output was simulated only. Compare each distribution with its own command:

| Distribution | Compare with | Done |
|---|---|---|
| Red Hat, Rocky, Alma 8 to 10 | `dnf updateinfo list --security` | [ ] |
| Red Hat 7 | `yum updateinfo list security` | [ ] |
| Debian, Ubuntu | `apt-get -s dist-upgrade` | [ ] |
| Amazon Linux 2023 | `dnf --releasever=latest updateinfo list --security` | [ ] |
| Amazon Linux 2 | `yum updateinfo list security` | [ ] |
| SUSE | `zypper list-patches --category security` | [ ] |

- [ ] A Red Hat system without a subscription does not pass.
- [ ] The arm64 package starts on an ARM server. It was not started before release.

## 7. Remote systems, shares, Group Policy

PowerShell remoting was not tested against a second Windows computer. SSH was tested against one Ubuntu server.

- [ ] A Linux system by name and by IP address returns the same result as a local run on it.
- [ ] A Windows system by name, as a domain administrator, returns the same result as a local run. Check System updates closely: Windows can refuse that query remotely, and the gate must then be red.
- [ ] A Windows system by IP address works, or reports what is required.
- [ ] A wrong password produces a clear message.
- [ ] Two computers run the tool from one share at the same time.
- [ ] The GPO procedure in `gpo/README.md` on a test OU delivers a report, and the report folder is not readable from a standard computer.
- [ ] `ScheduledTask.xml` pastes into the policy editor. It was written from the documented format and has not been pasted. If it fails, use the manual steps.
- [ ] `--collect` with `--expected` lists a computer that never reported.
- [ ] CrowdStrike Fusion: the checklist in `foundry/README.md`.

## 8. Dashboard

- [ ] Check two or three systems. All appear on the dashboard with the correct result.
- [ ] Power one off and check it again: it shows "Couldn't be checked", not passed.
- [ ] Import reports from an existing `history` folder: the counts are correct.
- [ ] Set `systems_folder` to a share and check from two computers. Both see the same list, and unauthorized users cannot open the folder.
- [ ] Assign systems to a block, then select that block.
- [ ] Export reports. `dashboard.html` opens in a browser, and consuming tools read the CSV and Markdown files.
- [ ] With hundreds of systems on a share, record the dashboard load time.

## 9. Network devices

Every make was built from vendor documentation and simulated responses. None has been a real device. SSH was tested against a real SSH server with a simulated switch behind it, SNMP against a real SNMP agent, and the APIs against a small web server. Start with a lab device and a read only account.

For each make in use:

- [ ] Name, version and model at the top are correct.
- [ ] A known good device passes, except the approved version until it is set.
- [ ] For any "could not be read" or "answered in a form this tool does not know" result, record make, version and command. This is a tool defect, not a device finding.
- [ ] On a lab device, enable telnet, remove the log server, change a setting without saving, and pull one power cord: each turns red.
- [ ] The device log shows only show and get commands, and the configuration is unchanged.

| Make | Verify | Done |
|---|---|---|
| Cisco IOS, IOS XE | A standalone switch must not require a partner. A stack with one member down must be red | [ ] |
| Cisco NX-OS, IOS XR, ASA | NX-OS over API and SSH returns the same result. ASA in multiple context mode | [ ] |
| Juniper | A setting inherited from a group counts; a deactivated one does not | [ ] |
| Arista | Over SSH the account must start in enable mode (`#`) | [ ] |
| Palo Alto | A Panorama managed firewall. Unsaved means uncommitted | [ ] |
| Fortinet | With and without virtual domains. API: clock and sensors | [ ] |
| Aruba | AOS-CX with VSX. AOS-S: `show running-config status` and `show ntp status` | [ ] |
| Check Point | `show ntp current` and `show config-state`. The account's shell must be clish | [ ] |
| F5 | Sign-in with a remote account. Clock with an administrator account | [ ] |
| Meraki | Firmware version, SNMP and SAML | [ ] |

- [ ] From Windows: SSH prompts for the password in its own window and the checks continue afterwards.
- [ ] A wrong password, a wrong API key and a blocked port each produce a clear message.
- [ ] Unknown certificate: the fingerprint matches the device. Answering No does not sign in.
- [ ] A device with legacy encryption: the message states what to add to the SSH settings.
- [ ] Compare Known CVEs for two devices with the vendor's page. The CVE list can lag behind it.
- [ ] `--devices devices.ini` with one device powered off: the rest are checked, that one is named, exit code 2.

## 10. Azure

Built from Microsoft documentation and simulated responses; not tested in a subscription.

- [ ] Sign-in works with `az login` and with an app registration holding only the Reader role.
- [ ] `--find-azure` returns every known appliance, firewall and gateway.
- [ ] A test machine with SSH open to Any is red. Restrict the source to one address and it passes. Repeat through a load balancer rule.
- [ ] A stopped appliance is red.
- [ ] An appliance with no route to it shows a warning; one with IP forwarding off is red.
- [ ] Azure Firewall, VPN gateway and Application Gateway: logs and protection match the portal.
- [ ] Remove the Reader role from the network's resource group: the gates turn red, not green.

## 11. Cloudflare

- [ ] A public host name behind Cloudflare is confirmed.
- [ ] A name that resolves directly to a server is red.
- [ ] A system with a Cloudflare tunnel is confirmed without a host name.

## 12. Known CVEs

- [ ] Review the "not in the CVE list" warning on a typical computer. For widely used programs, add an entry to `tools/software_map.json`.
- [ ] Compare one system with your vulnerability scanner and investigate differences.
- [ ] **Update CVE list** works through your proxy. If not, use **Load CVE list**.
