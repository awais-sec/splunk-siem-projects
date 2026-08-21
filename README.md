# splunk-siem-projects

**Splunk SIEM Log Analysis Projects** — Seven projects analyzing real log datasets across network protocols using Splunk SIEM. Each project covers ingestion, SPL query building, event correlation, anomaly detection, and documented findings.

---

## Projects

| # | Protocol | Focus | Key Findings |
|---|---|---|---|
| 00 | Reference Guide | SPL syntax, search commands, detection templates | Complete Splunk reference |
| 01 | DNS | Suspicious lookups, high-frequency queries, DNS tunneling indicators | Tunneling patterns, anomalous domains |
| 02 | FTP | Unauthorized access, brute force, unusual data transfers | Credential stuffing, large transfers |
| 03 | HTTP | Web scanning, suspicious user agents, attack patterns | Scanner activity, status code anomalies |
| 04 | SSH | Failed logins, credential stuffing, suspicious source IPs | Brute force campaigns, successful from odd IPs |
| 05 | Tunnel | Covert tunnel traffic, C2 communication indicators, exfiltration | Tunneling through allowed protocols |
| 06 | SMTP | Spam campaigns, phishing relay, spoofed senders | Bulk sending patterns, relay abuse |

---

## Tools & Skills

- **Splunk** — Log ingestion, indexing, dashboards
- **SPL (Search Processing Language)** — Custom detection queries, stats, timechart, rex
- **Log Analysis** — Protocol-level event analysis and correlation
- **Alert Building** — Threshold-based and behavioral detections

---

## Structure

Each project folder contains:
- Full analysis report (PDF)
- Key SPL queries used
- Findings and recommendations

---

## Author

**Awais Ahmed** — Security Operations Analyst | DFIR Practitioner  
[Portfolio](https://awais-sec.github.io) · [LinkedIn](https://www.linkedin.com/in/awais-sec/)
