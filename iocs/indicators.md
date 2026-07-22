# Indicators of Compromise (IOCs)

## Network IOCs

| Type | Indicator | Description |
|------|-----------|-------------|
| IP Address | 153.92.1.49 | Lumma Stealer C2 server |
| Domain | whitepepper.su | Lumma Stealer C2 domain (SNI/Host) |
| Port | TCP 80 | HTTP victim fingerprinting |
| Port | TCP 443 | TLS encrypted C2 communication |

## HTTP Indicators

| Field | Value |
|-------|-------|
| Request Path | /api/set_agent |
| Request Method | POST |
| Parameter | id=3BF67EC05320C5729578BE4C0ADF174C |
| Parameter | token=842e2802df0f0a06b4ed51f12f4387e761523b |
| User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36 |
| Server Header | nginx/1.29.1 |

## Host IOCs

| Type | Value |
|------|-------|
| Infected IP | 10.1.21.58 |
| MAC Address | 00:21:5d:c8:0e:f2 |
| Hostname | DESKTOP-ES9F3ML |
| Domain User | gwyatt |
| Full Name | Gabriel Wyatt |
| Domain | win11office.com |

## Suricata/Alert Reference

```
Signature: ET MALWARE Lumma Stealer Victim Fingerprinting Activity
Triggered on: 153.92.1.49:80
Alert Time: 2026-01-27 23:05 UTC
```

## Recommended Blocklist Additions

```
153.92.1.49
whitepepper.su
```
