# Splunk SIEM Log Analysis: SOC Portfolio

A hands-on Splunk SIEM portfolio covering the full workflow from raw log ingestion and custom field extraction to SPL-based investigation, behavioral analysis, anomaly detection, and IOC identification.

The core work is a **six-project log-analysis series** covering DNS, FTP, HTTP, SSH, tunneling, and SMTP. The repository also includes **two standalone Splunk Classic Dashboards** built from the same practical log-analysis work, plus a consolidated reference guide.

> **Classification:** Educational Use

## What This Repository Demonstrates

- Splunk Enterprise data ingestion using the **Add Data → Upload** workflow
- Custom field extraction from unstructured log data using the **Field Extractor**
- Practical SPL from basic searches to `stats`, `where`, `eval`, `case()`, `timechart`, `bin`, `dc()`, `top`, `rare`, `rex`, `sort`, and `anomalydetection`
- Traffic and authentication profiling using source/destination IPs, ports, users, methods, response codes, and protocol fields
- Detection of reconnaissance, brute-force activity, tunneling, anomalous transfers, and injection-style probes
- IOC identification and investigation-focused findings rather than simple log visualization
- Dashboard construction for turning investigation queries into reusable SOC views

## Log Analysis Projects

| # | Project | Key Finding / Focus |
|---|---------|---------------------|
| 1 | [Analyzing DNS Logs Using Splunk SIEM](01-dns/README.md) | Custom DNS field extraction and traffic profiling; captured activity was consistent with normal endpoint background traffic. |
| 2 | [Analyzing FTP Log Files Using Splunk SIEM](02-ftp/README.md) | One host generated ~94% of FTP traffic; an anonymous session attempted to retrieve `.bash_history`; five `.exe` transfers were also observed. |
| 3 | [Analyzing HTTP Logs Using Splunk SIEM](03-http/README.md) | DirBuster directory enumeration, a NESSUS scanner signature, ~74% 404 responses, and one host responsible for ~60% of analyzed traffic. |
| 4 | [Analyzing SSH Logs Using Splunk SIEM](04-ssh/README.md) | 5,069 failed authentications, concentrated into one hour; analysis separated a vertical brute force from a horizontal subnet sweep using `dc()`. |
| 5 | [Analyzing Tunnel Logs Using Splunk SIEM](05-tunnel/README.md) | 280-event TEREDO capture; all events used TEREDO on UDP 3544, involving three internal hosts and 81 external peers. |
| 6 | [Analyzing SMTP Logs Using Splunk SIEM](06-smtp/README.md) | A blind command-injection probe using a `sleep 5` timing payload was found in a mail envelope field. |

## Splunk Dashboards

These dashboards turn the investigation queries into reusable visual views. Each dashboard includes its own README with the SPL used for its panels and screenshots in its `media/` directory.

| Dashboard | Purpose |
|-----------|---------|
| [Apache Logs Dashboard](apache-logs-dashboard/README.md) | Web traffic overview covering total requests, successful responses, client/server errors, top requested URIs, top client IPs, and geographic traffic distribution. |
| [SSH Logs Dashboard](ssh-logs-dashboard/README.md) | SSH authentication overview covering total events, successful and failed logins, unauthenticated connections, targeted usernames, possible brute-force sources, and geographic distribution. |

## Reference Guide

[**Splunk SIEM Log Analysis: The Complete Reference**](07-guide/README.md)

The reference guide consolidates the six log-analysis projects into a standalone study and investigation resource covering:

- SPL from beginner to advanced techniques used throughout the series
- Log-format and extracted-field references for all six sources
- IOC hunting guidance by log type
- Findings from all six investigations
- Cross-cutting SOC analysis techniques and takeaways

## Repository Structure

```text
splunk-siem-projects/
│
├── 01-dns/
│   ├── README.md
│   └── media/
│
├── 02-ftp/
│   ├── README.md
│   └── media/
│
├── 03-http/
│   ├── README.md
│   └── media/
│
├── 04-ssh/
│   ├── README.md
│   └── media/
│
├── 05-tunnel/
│   ├── README.md
│   └── media/
│
├── 06-smtp/
│   ├── README.md
│   └── media/
│
├── 07-guide/
│   └── README.md
│
├── apache-logs-dashboard/
│   ├── README.md
│   └── media/
│
├── ssh-logs-dashboard/
│   ├── README.md
│   └── media/
│
└── README.md
```

Each log-analysis project is self-contained with its own write-up and supporting screenshots. The dashboard projects follow the same pattern, with the dashboard SPL documented alongside setup and final-dashboard screenshots.

## Analysis Workflow

The projects follow a repeatable SOC workflow:

```text
Raw Log
   ↓
Ingest into Splunk
   ↓
Assign Source Type / Host / Index
   ↓
Initial Search & Scoping
   ↓
Custom Field Extraction
   ↓
Validate Extracted Fields
   ↓
Traffic / Authentication Profiling
   ↓
Behavior & Anomaly Detection
   ↓
IOC Identification
   ↓
Security Findings
   ↓
Dashboard / Reference Documentation
```

This structure keeps the repository focused on **practical SOC investigation skills** rather than presenting SPL commands as isolated syntax exercises.

## Skills Covered

**SIEM / SOC**
- Splunk Enterprise
- SPL query development
- Log ingestion and normalization
- Field extraction
- Security event triage
- IOC identification
- Behavioral analysis
- Dashboard development

**Log Sources**
- DNS
- FTP
- HTTP
- SSH
- TEREDO tunneling
- SMTP

**Detection Themes**
- Brute-force authentication
- Horizontal and vertical scanning
- Directory enumeration
- Vulnerability scanning
- Suspicious file transfers
- DNS anomaly hunting
- Tunneling visibility
- Command-injection probing

## Notes

All analysis in this repository is based on lab/educational datasets and is intended for learning and portfolio demonstration. Findings should be validated and correlated with additional telemetry before being treated as confirmed incidents in a production environment.
