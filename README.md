# 🕵️ Wireshark — PCAP Traffic Analysis & Incident Report

A full SOC investigation of a **Lumma Stealer** infection, based on a real-world traffic capture exercise from malware-traffic-analysis.net. This report documents the complete analyst workflow — from SIEM alert to identifying the infected host, user, and malicious C2 infrastructure.

> **Lab 7** of the SOC Home Lab Series — builds on [Lab 1 (NSM)](https://github.com/Gitlovess/nsm-lab) | [Lab 2 (pfSense IPS)](https://github.com/Gitlovess/pfSense-Suricata-IPS-lab) | [Lab 3 (Windows Hardening)](https://github.com/Gitlovess/Windows-10-Endpoint-Hardening) | [Lab 4 (Linux Hardening)](https://github.com/Gitlovess/linux-hardening-lab) | [Lab 5 (SOC Automation)](https://github.com/Gitlovess/soc-automation-lab) | [Lab 6 (AD + Splunk)](https://github.com/Gitlovess/ad-splunk-lab)

---

## 🎯 What This Proves

Every SOC L1 analyst must be able to take a PCAP file and independently reconstruct what happened — no SIEM dashboard to lean on, just raw packets. This lab proves I can:
- Investigate a SIEM alert down to the infected host, user, and hostname
- Extract IOCs from HTTP, DNS, Kerberos, and SAMR traffic
- Identify malware family behavior (Lumma Stealer fingerprinting)
- Write a structured incident report usable by an incident response team

---

## 📋 Incident Summary

| Field | Details |
|-------|---------|
| **Alert** | ET MALWARE Lumma Stealer Victim Fingerprinting Activity |
| **Alert Trigger IP** | 153.92.1.49 |
| **Alert Port** | TCP 80 / 443 |
| **Alert Time** | 2026-01-27 23:05 UTC |
| **Environment Domain** | win11office.com |
| **AD Environment Name** | WIN11OFFICE |
| **Domain Controller** | 10.1.21.2 (WIN-LU4L24X3UB7) |
| **LAN Segment** | 10.1.21.0/24 |

---

## 🔍 Investigation Findings

### 1. PCAP Overview

![Capture File Properties](screenshots/01-capture-properties.png)

| Property | Value |
|----------|-------|
| Total Packets | 51,181 |
| Time Span | ~623 seconds (10m 23s) |
| SHA256 Hash | f755444d0b6eac847e07b73dea0774084b232d8577f536547a12f39b959d7833 |

### 2. Infected Host Identification

Filtering for traffic to/from the known C2 IP `153.92.1.49` immediately revealed the internal host in contact with it.

![C2 Traffic Filter](screenshots/02-c2-traffic-filter.png)

**Filter used:**
```
ip.addr == 153.92.1.49
```

### 3. DHCP — Hostname & MAC Address

![DHCP Request](screenshots/03-dhcp-request.png)

The DHCP Request packet revealed both the hostname and MAC address of the infected machine in a single packet.

### 4. Kerberos — Username Identification

![Kerberos AS-REQ](screenshots/04-kerberos-username.png)

**Filter used:**
```
kerberos.CNameString == "gwyatt"
```

Kerberos AS-REQ/AS-REP/TGS-REP traffic confirmed the authenticated domain username tied to the infected host.

### 5. SAMR Protocol — Full Name Lookup

Since the full name isn't always present in Kerberos traffic, I pivoted to **SAMR (Security Account Manager Remote)** protocol traffic between the host and domain controller — used for account lookups.

![SAMR QueryUserInfo Response](screenshots/05-samr-fullname.png)

**Technique used:** String search inside `QueryUserInfo response` packet for the surname `Wyatt`, revealing the full domain account name.

```
Full Name: Gabriel Wyatt
```

### 6. HTTP Traffic — Lumma Stealer Fingerprinting

![HTTP Requests to whitepepper.su](screenshots/06-http-fingerprinting.png)

The infected host made repeated HTTP GET/POST requests to `whitepepper.su`, matching the Lumma Stealer victim fingerprinting pattern:

```
POST /api/set_agent?id=3BF67EC05320C5729578BE4C0ADF174C&token=842e2802df0f0a06b4ed51f12f4387e...
GET /favicon.ico HTTP/1.1
```

### 7. TLS Client Hello — SNI Domain Confirmation

![TLS Client Hello whitepepper.su](screenshots/07-tls-client-hello.png)

Multiple TLS Client Hello packets show the **SNI (Server Name Indication)** field confirming the malicious domain across both HTTP and HTTPS connections:

```
Client Hello (SNI=whitepepper.su)
```

### 8. TCP Stream Reconstruction — Full Request

![TCP Stream Follow](screenshots/08-tcp-stream-followed.png)

Followed the full TCP stream of the `set_agent` API call showing the complete victim fingerprinting exchange, including the User-Agent string and response headers (`nginx/1.29.1`) confirming the attacker's C2 server software.

---

## ✅ Investigation Answers

| Question | Answer |
|----------|--------|
| **Infected IP** | `10.1.21.58` |
| **MAC Address** | `00:21:5d:c8:0e:f2` |
| **Hostname** | `DESKTOP-ES9F3ML` |
| **Username** | `gwyatt` |
| **Full Name** | `Gabriel Wyatt` |
| **Malicious Domain** | `whitepepper.su` |

---

## 🦠 About Lumma Stealer

Lumma Stealer is an information-stealing malware-as-a-service (MaaS) commonly distributed via malvertising, fake CAPTCHA pages, and cracked software. Once executed, it performs **victim fingerprinting** — sending a unique agent ID and token to its C2 server to register the infected machine before exfiltrating browser credentials, crypto wallets, and session cookies.

### Attack Chain Observed

```
Victim Machine (DESKTOP-ES9F3ML)
      ↓
Lumma Stealer executed
      ↓
HTTP POST /api/set_agent → whitepepper.su
      (Victim fingerprinting — agent ID + token registration)
      ↓
Repeated GET /favicon.ico + POST /api/set_agent
      (Beaconing / persistence check-in)
      ↓
TLS connections to whitepepper.su
      (Encrypted C2 communication)
```

---

## 🚨 Recommended Containment Actions

- [ ] Isolate host `DESKTOP-ES9F3ML` (10.1.21.58) from the network immediately
- [ ] Reset credentials for user `gwyatt` (Gabriel Wyatt) — assume full credential compromise
- [ ] Block `whitepepper.su` at the firewall/proxy level
- [ ] Block IP `153.92.1.49` at perimeter firewall
- [ ] Scan host for Lumma Stealer artifacts and remove persistence mechanisms
- [ ] Check browser saved credentials and force password resets for all accounts used on the host
- [ ] Review other hosts on `10.1.21.0/24` for the same C2 indicators

---

## 📁 Repository Structure

```
lumma-stealer-pcap-analysis/
├── README.md                          # This file — full investigation report
├── iocs/
│   └── indicators.md                  # All extracted IOCs
└── screenshots/
    ├── 01-capture-properties.png
    ├── 02-c2-traffic-filter.png
    ├── 03-dhcp-request.png
    ├── 04-kerberos-username.png
    ├── 05-samr-fullname.png
    ├── 06-http-fingerprinting.png
    ├── 07-tls-client-hello.png
    └── 08-tcp-stream-followed.png
```

---

## 🎯 Skills Demonstrated

- Wireshark packet analysis and filtering
- DHCP traffic analysis for asset identification
- Kerberos protocol analysis for user attribution
- SAMR protocol analysis for full name resolution (advanced technique)
- HTTP/TLS traffic analysis and SNI extraction
- TCP stream reconstruction
- Malware family behavior identification (Lumma Stealer)
- IOC extraction and documentation
- Incident report writing for IR team handoff

---

## 📌 References

- [Malware Traffic Analysis — Training Exercises](https://malware-traffic-analysis.net/training-exercises.html)
- [Lumma Stealer Overview — Any.Run](https://any.run/malware-trends/lumma)
- [MITRE ATT&CK T1555 — Credentials from Password Stores](https://attack.mitre.org/techniques/T1555/)
- [Wireshark Documentation](https://www.wireshark.org/docs/)

---

## 🔗 SOC Home Lab Series

| Lab | Project | Status |
|-----|---------|--------|
| Lab 1 | [NSM Stack — TShark + Zeek + Suricata IDS](https://github.com/Gitlovess/nsm-lab) | ✅ Complete |
| Lab 2 | [pfSense Firewall + Suricata IPS](https://github.com/Gitlovess/pfSense-Suricata-IPS-lab) | ✅ Complete |
| Lab 3 | [Windows 10 Endpoint Hardening](https://github.com/Gitlovess/Windows-10-Endpoint-Hardening) | ✅ Complete |
| Lab 4 | [Linux Server Hardening](https://github.com/Gitlovess/linux-hardening-lab) | ✅ Complete |
| Lab 5 | [SOC Automation — Wazuh + Shuffle + TheHive](https://github.com/Gitlovess/soc-automation-lab) | ✅ Complete |
| Lab 6 | [Active Directory + Splunk](https://github.com/Gitlovess/ad-splunk-lab) | ✅ Complete |
| Lab 7 | Wireshark PCAP Analysis (this repo) | ✅ Complete |
