# defense-in-depth-soc-lab-pfsense-wazuh
End-to-end Blue Team SOC lab integrating pfSense, Squid Proxy, ClamAV (C-ICAP), Syslog-NG, and Wazuh SIEM with custom rules, EICAR malware blocking, and Incident Response.

# 🛡️ Defense-in-Depth SOC Monitoring Lab: pfSense, Squid Proxy, ClamAV & Wazuh SIEM

> **Consolidated Malware Detection, Centralized Logging & Incident Response Documentation**  
> **Role:** SOC Analyst Intern (Blue Team) | **Organization:** ITSimplera Solutions | **Track:** Week 3 – Defense-in-Depth Lab

---

## 📌 Project Overview

This repository documents the end-to-end design, deployment, and validation of a layered Security Operations Center (SOC) monitoring environment inside an isolated virtual lab. The architecture integrates perimeter firewalling, outbound web-traffic inspection, real-time antivirus scanning, centralized syslog forwarding, and SIEM correlation and alerting.

### 🎯 Key Objectives
* **Perimeter Security:** Deploy **pfSense** as the central NAT gateway between the internal LAN and external WAN to route, filter, and log network traffic.
* **Web Traffic Mediation:** Configure **Squid Proxy** (Port `3128`, transparent and manual modes) to intercept and mediate outbound HTTP/HTTPS requests.
* **Real-Time Malware Blocking:** Integrate **ClamAV** via **C-ICAP (`SquidClamAV`)** with Squid to scan downloaded files in real time and block known malware signatures before they reach endpoints.
* **Centralized Log Ingestion:** Forward firewall, system, DHCP, and proxy logs to the **Wazuh SIEM Manager** over **UDP Port `514`** using `Syslog-NG` / `rsyslog`.
* **Custom Detection Engineering:** Author and validate custom XML decoders and detection rules using `wazuh-logtest` and `wazuh-analysisd`.
* **Incident Response Validation:** Simulate a malware download using the harmless **EICAR test file**, verify proxy blocking and SIEM dashboard alerting, and document a 6-phase Incident Response Plan.

---

## 🏗️ Lab Architecture & Network Topology

All virtual machines operate inside an isolated internal virtual network (`192.168.1.0/24`) to ensure simulated malware tests remain safely contained.

```text
[ Internet / WAN ]
        │
        ▼
┌──────────────────────────────────────────────────────────┐
│ pfSense Firewall & NAT Gateway (192.168.1.1)             │
│ • Squid Proxy (Port 3128) + ClamAV / C-ICAP              │
│ • pfBlockerNG DNSBL                                      │
│ • Syslog-NG forwarding logs over UDP 514                 │
└────────────────────────────┬─────────────────────────────┘
                             │ (LAN: 192.168.1.0/24)
             ┌───────────────┴───────────────┐
             ▼                               ▼
┌─────────────────────────┐     ┌──────────────────────────┐
│ Wazuh SIEM Server       │     │ Endpoint / Test Client   │
│ IP: 192.168.1.103       │     │ IP: 192.168.1.102        │
│ • Wazuh Manager/Indexer │◄────│ • Kali / Parrot OS       │
│ • UDP 514 Syslog Listen │     │ • Wazuh Agent (ID: 001)  │
│ • Custom Rules/Decoders │     │ • EICAR Test Generator   │
└─────────────────────────┘     └──────────────────────────┘
```

### 🖥️ Infrastructure Components

| Component | Software / OS | Lab IP Address | Primary Role |
| :--- | :--- | :--- | :--- |
| **Firewall & Proxy Gateway** | pfSense CE 2.8.1 (`Squid` + `ClamAV`) | `192.168.1.1` | NAT gateway, firewall filtering, DNSBL, web proxy, real-time AV scanning, Syslog forwarding |
| **SIEM Server** | Wazuh 4.14.6 (Manager, Indexer, Dashboard) | `192.168.1.103` | Log ingestion (`UDP 514`), agent comms (`TCP 1514`), custom decoding/rules, dashboard (`HTTPS 443`) |
| **Endpoint / Test Client** | Kali Linux / Parrot Security OS (`Wazuh Agent`) | `192.168.1.102` | Generates test web, ICMP, and EICAR download traffic; accesses pfSense WebGUI |

---

## ⚙️ Configuration & Detection Engineering Highlights

### 1. Syslog-NG Forwarding (`pfSense` ➔ `Wazuh`)
Configured `Syslog-NG` on pfSense to forward firewall, system, DHCP, and Squid/ClamAV logs to the Wazuh Manager over UDP `514`:
```scl
destination WAZUH {
    network("192.168.1.103" port(514) transport("udp"));
};

log {
    source(_DEFAULT);
    destination(WAZUH);
};
```


### 2. Custom Wazuh Decoders (`/var/ossec/etc/decoders/local_decoder.xml`)
Created custom decoders to parse `SquidClamAV`, `dhcpd`, and `filterlog` events:
```xml
<decoder name="squid-clamav">
  <prematch>clamav</prematch>
  <regex>(.*)</regex>
  <order>message</order>
</decoder>

<decoder name="pfsense-dhcpd">
  <program_name>^dhcpd\$</program_name>
  <prematch>DHCPDISCOVER|DHCPOFFER|DHCPREQUEST|DHCPACK|DHCPDECLINE</prematch>
</decoder>

<decoder name="pfsense-filterlog">
  <program_name>^filterlog\$</program_name>
</decoder>
```


### 3. Custom Detection Rules (`/var/ossec/etc/rules/local_rules.xml`)
Mapped decoded events to severity-rated SIEM alerts:
```xml
<group name="clamav">
  <rule id="100500" level="12">
    <decoded_as>squid-clamav</decoded_as>
    <description>Malware detected by ClamAV</description>
  </rule>
</group>

<group name="pfsense,dhcp,">
  <rule id="100100" level="5">
    <decoded_as>pfsense-dhcpd</decoded_as>
    <description>pfSense DHCP Event Detected</description>
  </rule>
</group>

<group name="pfsense,firewall,">
  <rule id="100101" level="7">
    <decoded_as>pfsense-filterlog</decoded_as>
    <description>pfSense Firewall Block Event</description>
  </rule>
</group>
```


---

## 🧪 Testing, Validation & Evidence

1. **Network & DNSBL Verification:** Verified ICMP routing (`ping 8.8.8.8`) and confirmed `pfBlockerNG` DNSBL interception of blacklisted domains before leaving the LAN.
2. **Packet & Listener Verification:** Confirmed Wazuh UDP `514` port binding via `netstat -anu | grep 514` and verified incoming pfSense syslog packets using `sudo tcpdump -ni eth0 udp port 514`.
3. **Offline Rule Testing:** Validated XML syntax (`wazuh-analysisd -t`) and tested sample logs against `wazuh-logtest`, confirming **Rule `100500` (Level 12)** fires on ClamAV virus events.
4. **Live EICAR Malware Simulation:** Attempted to download `eicar.com` from the Kali endpoint. **SquidClamAV** intercepted the stream, served a red block warning page (`Eicar-Test-Signature`), and triggered a high-severity alert on the **Wazuh Threat Hunting Dashboard**.

---

## 🚨 6-Phase Incident Response Lifecycle

| Phase | Action Performed / Procedure |
| :--- | :--- |
| **1. Detection** | Wazuh ingests the ClamAV/pfSense syslog event and triggers high-severity **Rule `100500`**. Analyst triages whether the alert is an EICAR test or active malware. |
| **2. Analysis** | Correlate Squid proxy logs (`access.log`), pfSense firewall logs, source IP (`192.168.1.102`), requested URL, and endpoint telemetry in Wazuh. |
| **3. Containment** | SquidClamAV blocks the download at the proxy layer prior to endpoint delivery. In a live incident, block the malicious IP/domain at pfSense and isolate the host. |
| **4. Eradication** | Verify no malicious payload reached the endpoint; run a full host antivirus scan and remove any temporary artifacts. |
| **5. Recovery** | Confirm health across `pfSense`, `Squid`, `C-ICAP/ClamAV`, `Syslog-NG`, and `wazuh-manager`, then restore normal network operations. |
| **6. Lessons Learned** | Refine custom Wazuh rules, update DNSBL/proxy blocklists, and document findings in the incident report. |

---

## 🛠️ Quick-Reference SOC Commands

```bash
# Validate Wazuh XML rules and decoders
sudo /var/ossec/bin/wazuh-analysisd -t

# Test custom decoders and rules interactively
sudo /var/ossec/bin/wazuh-logtest

# Verify Wazuh Manager is listening on UDP 514
netstat -anu | grep 514

# Capture live incoming syslog traffic from pfSense
sudo tcpdump -ni eth0 udp port 514

# Monitor live Wazuh alerts
sudo tail -f /var/ossec/logs/alerts/alerts.log
```


---

## 📂 Repository Contents
* 📄 **[Full Investigation Report (PDF)](./Week%203%20SOC%20Internship%20Report%20-%20Hassan%20Zaman.pdf)** — Complete step-by-step Week 03 Malware Incident Response report covering Oracle VM VirtualBox lab setup (Kali Linux client, pfSense, Snort, Wazuh SIEM & FIM, ClamAV), EICAR testing, hashes/IOCs/IOAs, MITRE ATT&CK mapping, and the NIST SP 800-61 Rev. 2 incident response plan.
