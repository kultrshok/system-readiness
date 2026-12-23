#!/usr/bin/env python3
# azure: reads what Azure knows about a virtual appliance or one of its own network services. Every request to Azure is a GET.
"""The Reader role is enough. Signing in works with an app registration (AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_CLIENT_SECRET)
or with the sign-in the Azure command line already has. The token stays in memory.

Client.get() and Client.all() ask Azure, Simulated answers from a scenario. Appliance turns the answers into what the gates need.
"""

import ipaddress
import json
import os
import re
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit

import crash_log
import device_api
import platforms
from common import CantTell
from remote import ConnectError

CLOUDS = {
	"public": ("https://login.microsoftonline.com", "https://management.azure.com"),
	"usgov": ("https://login.microsoftonline.us", "https://management.usgovcloudapi.net"),
	"china": ("https://login.partner.microsoftonline.cn", "https://management.chinacloudapi.cn"),
}
# the last provider in a path decides the version of the answer
VERSIONS = {"microsoft.compute": "2024-07-01", "microsoft.network": "2024-05-01", "microsoft.insights": "2021-05-01-preview", "microsoft.resourcehealth": "2022-10-01"}
# lists of subscriptions and of resource groups
SUBSCRIPTIONS, TEAMS = "2022-12-01", "2021-04-01"
RESOURCE = re.compile(r"/subscriptions/[0-9a-f-]{36}/resourcegroups/[\w.()-]{1,90}/providers/(microsoft\.compute/virtualmachines|microsoft\.network/(?:azurefirewalls|virtualnetworkgateways|applicationgateways))/[\w.-]{1,80}", re.IGNORECASE)
MACHINE = "microsoft.compute/virtualmachines"
LABELS = {
	MACHINE: "Virtual appliance", "microsoft.network/azurefirewalls": "Azure Firewall", "microsoft.network/virtualnetworkgateways": "Azure virtual network gateway", "microsoft.network/applicationgateways": "Azure Application Gateway",
}
MAKERS = (
	("paloaltonetworks", "", "paloalto-panos"), ("fortinet", "fortigate", "fortinet-fortios"), ("cisco", "asav", "cisco-asa"), ("cisco", "csr", "cisco-ios"), ("cisco", "c8000", "cisco-ios"),
	("checkpoint", "", "checkpoint-gaia"), ("f5-networks", "", "f5-bigip"), ("arista-networks", "", "arista-eos"), ("juniper-networks", "", "juniper-junos"),
)
# makers whose other products count as appliances too, without a make this tool can sign in to
OTHERS = {"cisco", "fortinet", "barracudanetworks", "sophos", "zscaler", "citrix", "vmware-inc", "silver-peak-systems", "riverbed", "a10networks", "netgate", "velocloud", "versanetworks", "aviatrix-systems"}
FRESH = 120
MAX_PAGES = 200


def cleanId(text):
	text = text.strip().rstrip("/")
	if not RESOURCE.fullmatch(text):
		raise ConnectError("azure has to be the resource ID of a virtual machine, Azure Firewall, virtual network gateway or application gateway. The Azure portal shows it under Properties. --find-azure lists them all.")
	return text


def cloud():
	name = os.environ.get("AZURE_CLOUD", "public").strip().lower() or "public"
	if name not in CLOUDS:
		raise ConnectError("AZURE_CLOUD has to be one of: %s." % ", ".join(CLOUDS))
	return CLOUDS[name]


# ------------------------------------------------------------ sign-in
def appToken(login, manage):
	"""(token, seconds it is valid) for the app registration in the environment."""
	tenant = os.environ["AZURE_TENANT_ID"].strip()
	if not re.fullmatch(r"[\w.-]{1,100}", tenant):
		raise ConnectError("AZURE_TENANT_ID is not a tenant ID.")
	body = urlencode({"grant_type": "client_credentials", "client_id": os.environ["AZURE_CLIENT_ID"].strip(), "client_secret": os.environ["AZURE_CLIENT_SECRET"], "scope": manage + "/.default"}).encode("ascii")
	status, data = device_api.webAnswer(urllib.request.Request("%s/%s/oauth2/v2.0/token" % (login, tenant), body, device_api.AGENT))
	if status != 200:
		raise ConnectError("Azure did not accept the app registration (HTTP %d). Check AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_CLIENT_SECRET, and whether the secret has expired." % status)
	try:
		answer = json.loads(data)
		return answer["access_token"], float(answer.get("expires_in", 300))
	except (ValueError, KeyError, TypeError) as error:
		# the answer may hold the token, so only the kind of error is written down
		crash_log.record("Azure's sign-in answer could not be read (%s)" % type(error).__name__)
		raise ConnectError("Azure answered the sign-in in a form this tool does not know.") from None


def commandLineToken(manage):
	program = shutil.which("az")
	# on Windows a program in the current folder would win. Only the installed one may answer
	if program is None or Path(program).resolve().parent == Path.cwd():
		raise ConnectError("There is no sign-in for Azure. Either set AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_CLIENT_SECRET for an app registration with the Reader role, or install the Azure command line and run az login.")
	try:
		done = subprocess.run([program, "account", "get-access-token", "--resource", manage + "/", "--output", "json"], stdin=subprocess.DEVNULL, capture_output=True, timeout=90, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
		if done.returncode:
			raise ConnectError("The Azure command line is not signed in. Run az login, then try again.")
		return json.loads(done.stdout)["accessToken"], 300.0
	except (OSError, subprocess.TimeoutExpired, ValueError, KeyError) as error:
		# the answer holds the token, so only the kind of error is written down
		crash_log.record("The Azure command line gave no sign-in (%s)" % type(error).__name__)
		raise ConnectError("The Azure command line did not answer as expected. Run az account show to see whether it works.") from None


class Client:
	"""Asks Azure. Answers are kept for two minutes, so many appliances of one subscription do not ask for the same list each time."""

	def __init__(self):
		self.login, self.manage = cloud()
		self.known, self.token, self.until = {}, "", 0.0
		self.sign()

	def sign(self):
		if all(os.environ.get(name) for name in ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET")):
			self.token, seconds = appToken(self.login, self.manage)
		else:
			self.token, seconds = commandLineToken(self.manage)
		self.until = time.monotonic() + seconds - 60

	def fetch(self, address):
		if time.monotonic() > self.until:
			self.sign()
		for attempt in range(4):
			status, data = device_api.webAnswer(urllib.request.Request(address, headers=dict(device_api.AGENT, Authorization="Bearer " + self.token)))
			if status != 429:
				break
			# too many questions at once: Azure wants a pause
			time.sleep(5 * (attempt + 1))
		if status == 200:
			return device_api.fromJson(data)
		if status in (401, 403):
			raise CantTell("Azure does not let this account see that (HTTP %d). It needs the Reader role on the subscription or resource group." % status)
		raise CantTell("Azure does not know this resource. It may have been removed or moved." if status == 404 else "Azure answered with HTTP %d." % status)

	def get(self, path):
		if not path.startswith("/"):
			raise CantTell("Azure named a part of this resource without saying where it is.")
		mark = path.lower()
		when, answer = self.known.get(mark, (0, None))
		if answer is None or time.monotonic() - when > FRESH:
			provider = re.findall(r"/providers/([\w.]+)", mark)
			address = self.manage + quote(path, safe="/$") + "?api-version=" + (VERSIONS[provider[-1]] if provider else TEAMS if "/resourcegroups" in mark else SUBSCRIPTIONS)
			answer = self.fetch(address)
			if isinstance(answer, dict) and answer.get("nextLink") and isinstance(answer.get("value"), list):
				answer = dict(answer, value=answer["value"] + self.rest(answer["nextLink"]))
			self.known[mark] = time.monotonic(), answer
		return answer

	def rest(self, address):
		"""The further pages of a list. The token only ever goes to Azure's own address."""
		found = []
		for _ in range(MAX_PAGES):
			if urlsplit(address)[:2] != urlsplit(self.manage)[:2]:
				raise CantTell("Azure pointed to an unexpected address for the rest of a list.")
			page = self.fetch(address)
			found += page.get("value", [])
			address = page.get("nextLink")
			if not address:
				return found
		raise CantTell("Azure's list does not end.")

	def all(self, path):
		return self.get(path).get("value", [])


class Simulated:
	"""Azure from a scenario: {path: answer}."""

	def __init__(self, answers):
		self.answers = {path.lower(): answer for path, answer in answers.items()}

	def get(self, path):
		if path.lower() not in self.answers:
			raise CantTell("Azure does not know this resource. It may have been removed or moved.")
		return self.answers[path.lower()]

	def all(self, path):
		return self.get(path).get("value", [])


def signIn(secrets):
	"""One client for a whole run, kept with the other secrets."""
	if getattr(secrets, "azure", None) is None:
		secrets.azure = Client()
	return secrets.azure


# ------------------------------------------------------------ one appliance
def props(item):
	return item.get("properties") or {}


def ident(item):
	return (item or {}).get("id") or ""


def group(path):
	"""/subscriptions/x/resourceGroups/y"""
	return "/".join(path.split("/")[:5])


def subscription(path):
	return "/".join(path.split("/")[:3])


def maker(machine):
	"""(kind or None, whether it is a network appliance) from what the machine was made from."""
	plan, image = machine.get("plan") or {}, (props(machine).get("storageProfile") or {}).get("imageReference") or {}
	publisher = str(plan.get("publisher") or image.get("publisher") or "").lower()
	offer = " ".join(str(part or "") for part in (plan.get("product"), plan.get("name"), image.get("offer"))).lower()
	for name, part, kind in MAKERS:
		if publisher == name and part in offer:
			return kind, True
	return None, publisher in OTHERS


def listOf(rule, name):
	"""One and many are two different fields in Azure's rules."""
	many = rule.get(name + "s") or (rule.get(name + "es")) or []
	return [str(item) for item in ([rule[name]] if rule.get(name) else []) + list(many)]


def everyone(source):
	"""Whether a source lets in anybody on the internet. AzureCloud means every customer of Azure, so it does too."""
	if source.lower() in ("*", "internet", "any") or source.lower().startswith("azurecloud"):
		return True
	try:
		network = ipaddress.ip_network(source, strict=False)
	except ValueError:
		return False
	return network.prefixlen < (8 if network.version == 4 else 20) and not network.is_private


def covers(rule, port):
	for item in listOf(rule, "destinationPortRange"):
		low, _, high = item.partition("-")
		if item == "*" or low.isdigit() and int(low) <= port <= int(high or low):
			return True
	return False


def reaches(rule, address, sure):
	"""Whether a rule is about this private address. When Azure's groups leave it open, `sure` is the answer."""
	targets = listOf(rule, "destinationAddressPrefix")
	if not targets:
		return sure
	for target in targets:
		if target.lower() in ("*", "any", "virtualnetwork"):
			return True
		try:
			if ipaddress.ip_address(address) in ipaddress.ip_network(target, strict=False):
				return True
		except ValueError:
			# another service tag
			if sure:
				return True
	return False


def letsIn(security, port, address):
	"""(whether anybody on the internet gets through to a TCP port, the name of the rule that decides)."""
	rules = (props(security).get("securityRules") or []) + (props(security).get("defaultSecurityRules") or [])
	inbound = [(props(rule), rule.get("name", "")) for rule in rules if str(props(rule).get("direction", "")).lower() == "inbound"]
	for rule, name in sorted(inbound, key=lambda row: row[0].get("priority", 65000)):
		allow = str(rule.get("access", "")).lower() == "allow"
		sources = listOf(rule, "sourceAddressPrefix")
		if str(rule.get("protocol", "*")).lower() not in ("*", "tcp") or not covers(rule, port):
			continue
		# when in doubt an allow counts and a deny does not
		if not reaches(rule, address, allow) or not any(map(everyone if allow else lambda source: source.lower() in ("*", "internet", "0.0.0.0/0"), sources)):
			continue
		return allow, name
	return False, "the default"


class Appliance:
	def __init__(self, client, path):
		self.client, self.path, self.type = client, path, "/".join(path.split("/")[6:8]).lower()
		self.name = path.split("/")[-1]
		self.label = LABELS[self.type]
		try:
			self.box = client.get(path)
		except CantTell as error:
			raise ConnectError("%s could not be read from Azure. %s" % (self.name, error)) from error
		self.kind = maker(self.box)[0] if self.machine else None

	@property
	def machine(self):
		return self.type == MACHINE

	# ---- network cards
	def cards(self):
		return [self.client.get(ident(card)) for card in ((props(self.box).get("networkProfile") or {}).get("networkInterfaces") or [])]

	def balancers(self, card):
		"""The load balancers in front of a card: (balancer, the backend pools and forwarding rules of this card)."""
		mine = {ident(item).lower() for place in props(card).get("ipConfigurations") or [] for word in ("loadBalancerBackendAddressPools", "loadBalancerInboundNatRules") for item in props(place).get(word) or []}
		names = {"/".join(item.split("/")[:9]) for item in mine}
		return [(self.client.get(name), mine) for name in sorted(names)]

	def doors(self, card):
		"""How the internet can reach a card: (public address, private address, {port on the card: port outside} or None for all, whether it is shut without a rule)."""
		found, first = [], ""
		for place in props(card).get("ipConfigurations") or []:
			private = props(place).get("privateIPAddress", "")
			first = first or private
			if props(place).get("publicIPAddress"):
				public = self.client.get(ident(props(place)["publicIPAddress"]))
				found.append((props(public).get("ipAddress") or public.get("name", "a public address"), private, None, (public.get("sku") or {}).get("name") == "Standard"))
		for balancer, mine in self.balancers(card):
			fronts = {ident(front).lower(): front for front in props(balancer).get("frontendIPConfigurations") or []}
			for rule in (props(balancer).get("inboundNatRules") or []) + (props(balancer).get("loadBalancingRules") or []):
				used = props(rule)
				pools = [used.get("backendAddressPool")] + list(used.get("backendAddressPools") or [])
				front = fronts.get(ident(used.get("frontendIPConfiguration")).lower(), {})
				if not props(front).get("publicIPAddress") or str(used.get("protocol", "")).lower() == "udp" or not (ident(rule).lower() in mine or any(ident(pool).lower() in mine for pool in pools)):
					continue
				inner, outer = used.get("frontendPort") if used.get("enableFloatingIP") else used.get("backendPort"), used.get("frontendPort")
				found.append(("load balancer %s" % balancer.get("name", ""), first, {inner: outer}, (balancer.get("sku") or {}).get("name") != "Basic"))
		return found

	def security(self, card, private):
		"""The rule sets in front of a card: its own and the one of its subnet."""
		found = [props(card).get("networkSecurityGroup")]
		for place in props(card).get("ipConfigurations") or []:
			if props(place).get("privateIPAddress", "") == private and props(place).get("subnet"):
				found.append(props(self.client.get(ident(props(place)["subnet"]))).get("networkSecurityGroup"))
		return [self.client.get(ident(item)) for item in found if item]

	def exposed(self, ports, ignore):
		"""([open to everyone, in words], [cards that were left out])."""
		found, skipped = [], []
		for card in self.cards():
			name = card.get("name", "a network card")
			if name.lower() in ignore:
				skipped.append(name)
				continue
			for public, private, only, shut in self.doors(card):
				groups = self.security(card, private)
				for port in ports:
					if only is not None and port not in only:
						continue
					verdicts = [letsIn(item, port, private) for item in groups]
					if not all(open for open, _ in verdicts) or not verdicts and shut:
						continue
					outside = only[port] if only else port
					found.append("Port %s on %s (%s), let in by %s" % (outside, public, name, " and ".join(rule for _, rule in verdicts) or "having no rules at all"))
		return list(dict.fromkeys(found)), skipped

	# ---- the other questions
	def health(self):
		"""(state, reason) from Azure Resource Health."""
		answer = props(self.client.get(self.path + "/providers/Microsoft.ResourceHealth/availabilityStatuses/current"))
		return str(answer.get("availabilityState", "Unknown")), " ".join(str(answer.get("summary", "")).split())[:300]

	def state(self):
		"""([what is wrong], [what is good])."""
		bad, good = [], []
		made = str(props(self.box).get("provisioningState", "unknown"))
		(good if made == "Succeeded" else bad).append("setup: %s" % made)
		if self.machine:
			statuses = self.client.get(self.path + "/instanceView").get("statuses") or []
			power = next((item.get("displayStatus") or item["code"] for item in statuses if str(item.get("code", "")).lower().startswith("powerstate/")), "unknown")
			(good if power == "VM running" else bad).append("power: %s" % power)
		if self.type.endswith("applicationgateways"):
			running = str(props(self.box).get("operationalState", "unknown"))
			(good if running == "Running" else bad).append("operation: %s" % running)
		if self.type.endswith("virtualnetworkgateways"):
			for link in self.links():
				state = str(props(link).get("connectionStatus", "Unknown"))
				(good if state == "Connected" else bad).append("connection %s: %s" % (link.get("name", ""), state))
		return bad, good

	def links(self):
		"""The connections of a gateway. The list leaves their state out, so each one is asked."""
		rows = self.client.all(group(self.path) + "/providers/Microsoft.Network/connections")
		mine = self.path.lower()
		return [self.client.get(ident(row)) for row in rows if mine in (ident(props(row).get("virtualNetworkGateway1")).lower(), ident(props(row).get("virtualNetworkGateway2")).lower())]

	def forwarding(self):
		"""([cards that pass traffic on], [route tables that send traffic here])."""
		cards = self.cards()
		on = [card.get("name", "") for card in cards if props(card).get("enableIPForwarding")]
		addresses = {props(place).get("privateIPAddress") for card in cards for place in props(card).get("ipConfigurations") or []}
		for card in cards:
			for balancer, _ in self.balancers(card):
				addresses |= {props(front).get("privateIPAddress") for front in props(balancer).get("frontendIPConfigurations") or []}
		tables = self.client.all(subscription(self.path) + "/providers/Microsoft.Network/routeTables")
		return on, [table.get("name", "") for table in tables if any(props(route).get("nextHopIpAddress") in addresses - {None, ""} for route in props(table).get("routes") or [])]

	def redundancy(self):
		"""(whether a failure of one machine or building is survived, in words)."""
		zones, sku = self.box.get("zones") or [], self.box.get("sku") or props(self.box).get("sku") or {}
		if self.type.endswith("virtualnetworkgateways"):
			twin, spread = props(self.box).get("activeActive") is True, str(sku.get("name", "")).upper().endswith("AZ")
			return twin or spread, "%s, %s" % ("active-active" if twin else "active-standby", "spread over zones" if spread else "in one place")
		if not self.machine:
			return len(zones) > 1, "zones: %s" % (", ".join(zones) or "none")
		kind, place = maker(self.box), props(self.box)
		twins = [box for box in self.client.all(group(self.path) + "/providers/Microsoft.Compute/virtualMachines") if ident(box).lower() != self.path.lower() and maker(box) == kind]
		for word in ("availabilitySet", "virtualMachineScaleSet"):
			mine = ident(place.get(word)).lower()
			if mine and any(ident(props(box).get(word)).lower() == mine for box in twins):
				return True, "with a partner in the same %s" % ("availability set" if word == "availabilitySet" else "scale set")
		apart = [box.get("name", "") for box in twins if zones and box.get("zones") and set(box["zones"]) != set(zones)]
		return bool(apart), "partner in another zone: %s" % ", ".join(apart) if apart else "no partner in another zone or in the same availability set"

	def logs(self):
		"""Names of the settings that send logs somewhere."""
		found = []
		for row in self.client.all(self.path + "/providers/Microsoft.Insights/diagnosticSettings"):
			place = props(row)
			if any(item.get("enabled") for item in place.get("logs") or []) and any(place.get(word) for word in ("workspaceId", "storageAccountId", "eventHubAuthorizationRuleId", "marketplacePartnerId")):
				found.append(row.get("name", ""))
		return found

	def protection(self):
		"""([what is weak], what is good)."""
		place = props(self.box)
		policy = props(self.client.get(ident(place["firewallPolicy"]))) if place.get("firewallPolicy") else None
		if self.type.endswith("azurefirewalls"):
			mode = str((policy if policy is not None else place).get("threatIntelMode") or "Off")
			return ["Threat intelligence is off, so known bad addresses get through."] if mode.lower() == "off" else [], "Threat intelligence: %s." % mode.lower()
		if self.type.endswith("applicationgateways"):
			settings = (policy.get("policySettings") or {}) if policy is not None else place.get("webApplicationFirewallConfiguration") or {}
			on = settings.get("state") == "Enabled" if policy is not None else settings.get("enabled") is True
			mode = str(settings.get("mode") or settings.get("firewallMode") or "")
			return [] if on and mode == "Prevention" else ["Its web application firewall is %s." % ("only watching (%s), so it blocks nothing" % mode if on else "off")], "The web application firewall blocks attacks."
		sku = str((place.get("sku") or {}).get("name", "unknown"))
		return ["It is a Basic gateway: no IKEv2, no RADIUS sign-in and no way to set your own encryption."] if sku == "Basic" else [], "Gateway size %s." % sku


# ------------------------------------------------------------ finding them
def subscriptions(client):
	return [row for row in client.all("/subscriptions") if row.get("state", "Enabled") in ("Enabled", "Warned", "PastDue")]


def discover(client, say=lambda text: None):
	"""Every network appliance this account can see: [{"name", "azure", "kind", "label", "address"}], and what could not be read."""
	found, trouble = [], []
	for number, row in enumerate(rows := subscriptions(client), 1):
		say("Looking through subscription %d of %d" % (number, len(rows)))
		base = "/subscriptions/" + row["subscriptionId"]
		try:
			cards = {ident(card).lower(): card for card in client.all(base + "/providers/Microsoft.Network/networkInterfaces")}
			for box in client.all(base + "/providers/Microsoft.Compute/virtualMachines"):
				mine = [cards[ident(item).lower()] for item in (props(box).get("networkProfile") or {}).get("networkInterfaces") or [] if ident(item).lower() in cards]
				kind, known = maker(box)
				if known or any(props(card).get("enableIPForwarding") for card in mine):
					address = next((props(place).get("privateIPAddress", "") for card in sorted(mine, key=lambda card: not props(card).get("primary")) for place in props(card).get("ipConfigurations") or []), "")
					found.append({"name": box["name"], "azure": ident(box), "kind": kind or "auto", "label": platforms.KINDS[kind]["label"] if kind else LABELS[MACHINE], "address": address})
			places = {}
			for name in ("azureFirewalls", "applicationGateways"):
				places[name] = client.all(base + "/providers/Microsoft.Network/" + name)
			# Azure lists gateways by resource group only
			places["virtualNetworkGateways"] = [box for team in client.all(base + "/resourceGroups") for box in client.all("%s/resourceGroups/%s/providers/Microsoft.Network/virtualNetworkGateways" % (base, team["name"]))]
			for name, boxes in places.items():
				found += [{"name": box["name"], "azure": ident(box), "kind": "auto", "label": LABELS["microsoft.network/" + name.lower()], "address": ""} for box in boxes]
		except (CantTell, KeyError, TypeError, AttributeError) as error:
			crash_log.record("A subscription could not be read", error)
			trouble.append("%s: %s" % (row.get("displayName") or row["subscriptionId"], error if isinstance(error, CantTell) else "Azure answered in a form this tool does not know."))
	return found, trouble


def asList(found):
	"""The appliances as a devices.ini."""
	lines = [
		"; Appliances found in Azure. Each one is checked from the Azure side as it stands here.",
		"; To check the device itself as well, take the ; away from host and add how to reach it: see devices.example.ini.",
	]
	taken = set()
	for item in found:
		# one name can be in several resource groups
		name = next(name for name in [item["name"], "%s (%s)" % (item["name"], item["azure"].split("/")[4])] + ["%s %d" % (item["name"], number) for number in range(2, len(found) + 3)] if name.lower() not in taken)
		taken.add(name.lower())
		lines += ["", "[%s]" % name, "; " + item["label"], "azure = " + item["azure"]] + (["kind = " + item["kind"]] if item["kind"] != "auto" else []) + (["; host = " + item["address"]] if item["address"] else [])
	return "\n".join(lines) + "\n"
