# PEAK hunt H3 - LLM API egress from servers and jump hosts

> Limits: derived from FBI FLASH-20261113-001 (2026-11-13), which says to investigate contact with LLM API hosts from unexpected processes or servers. The four hosts are legitimate services: do not block them because of this hunt. Orlando Health has published no technical indicators, so this is not a detection of that intrusion. Expect many benign matches. An operator who runs the agent on their own infrastructure never contacts an LLM API from your network, so this hunt then finds nothing. Queries were not run on real telemetry.

## Prepare

**Hypothesis.** An operator runs an agent such as ARTEX on a server or jump host inside our network. The agent needs a language model, so a device with no business reason for it contacts `api.deepseek.com`, `open.bigmodel.cn`, `api.x.ai`, `api.anthropic.com` or the FBI-listed reseller `xcai.pro`, usually from a scripting process.

**ATT&CK.** T1071.001 (Web Protocols), T1090.003 (Multi-hop Proxy) as context for the egress path.

**Data sources.**
- Defender XDR `DeviceNetworkEvents` and `DeviceInfo` (`kql/k2_llm_api_egress_from_servers_and_scripts.kql`).
- `kql/k1_artex_network_indicators_and_user_agents.kql`, query A, for `xcai.pro` and the FBI addresses.
- Sysmon EID 22 (DNS query) for `sigma/02` and `sigma/04`; EID 3 (network connection) for `sigma/03`.
- Suricata sids 3189000005 to 3189000008; proxy and firewall logs for devices without EDR.
- The inventory of approved AI tools and their devices.

**Scope window.** The last 30 days. Start with servers, jump hosts, vendor access hosts and management workstations.

## Execute

**Method.**
1. Get the list of approved AI tooling devices and replace the placeholder in `kql/k2`. Without this step the result is mostly noise.
2. Run `kql/k2`. Review Priority 1 (server and scripting process), then 2. Sample Priority 3 and 4 only.
3. Run `kql/k1` query A. A device that appears in both results goes to the top.
4. Find devices that started LLM traffic only recently:

```kql
// Author: Jarmi
// Low confidence: first LLM API contact of a device in the last 7 days, compared with the 23 days before
let llm = dynamic(["api.deepseek.com", "open.bigmodel.cn", "api.x.ai", "api.anthropic.com"]);
let contacts = DeviceNetworkEvents
    | where Timestamp > ago(30d)
    | extend Extra = parse_json(tostring(AdditionalFields))
    | extend HostName = tolower(coalesce(tostring(Extra.query), tostring(Extra.server_name), extract(@"^(?:[A-Za-z]+:\/\/)?([^\/:?#]+)", 1, RemoteUrl)))
    | where HostName in (llm);
let before = contacts
    | where Timestamp < ago(7d)
    | distinct DeviceId;
contacts
| where Timestamp >= ago(7d) and DeviceId !in (before)
| summarize First = min(Timestamp), Last = max(Timestamp), Events = count(), Hosts = make_set(HostName), Processes = make_set(InitiatingProcessFolderPath, 10)
    by DeviceName, InitiatingProcessAccountName
| order by First desc
```

5. For each lead, list what the same process did inside the network:

```kql
// Author: Jarmi
// Set device and process from the lead. Many internal targets or ports from the same process raise the priority
let device = "<device_name_from_lead>";
let process = "<process_name_from_lead>";
DeviceNetworkEvents
| where Timestamp > ago(7d) and DeviceName =~ device and InitiatingProcessFileName =~ process
| where ipv4_is_private(RemoteIP)
| summarize Targets = dcount(RemoteIP), TargetSample = make_set(RemoteIP, 30), Ports = make_set(RemotePort, 30), Events = count()
    by InitiatingProcessAccountName, WindowStart = bin(Timestamp, 10m)
| order by Targets desc
```

6. On a lead device, check for a listener on TCP 8787, the default ARTEX console port. The port alone proves nothing:

```powershell
# Author: Jarmi
Get-NetTCPConnection -LocalPort 8787 -State Listen -ErrorAction SilentlyContinue |
  Select-Object LocalAddress, LocalPort, OwningProcess, @{n='Path';e={(Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue).Path}}
```

## Act

**Expected benign.**
- Approved coding assistants, chat integrations and data pipelines that call an LLM API.
- Vendor products with LLM features, for example documentation or ticketing tools on a server.
- Terminal servers and shared workstations where a person uses an AI tool.
- RStudio Server and other products that listen on 8787 by default.

**Escalation.**
- Escalate if a server or jump host without an approved use runs an interpreter that contacts an LLM API and many internal addresses.
- Escalate at once if the same device also contacted an FBI-listed address, or has an unexplained listener on 8787.
- Capture memory and the working folder of the process before isolation: prompts, target lists and API keys can be there.
- Unapproved but harmless use by staff is a policy matter. Pass it to the owner of the AI policy and add the device to the list.
- Continue with H2 for the account that ran the process.

## Knowledge

The question is not whether a host talks to an LLM API but whether this host has a reason to. That needs an inventory, so the lasting result of this hunt is the list of approved devices and a default-deny egress policy for servers. The FBI address list ages quickly; the egress policy does not.
