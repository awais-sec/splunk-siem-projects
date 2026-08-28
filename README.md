# Splunk SIEM Log Analysis: SOC Portfolio Series

A six-part hands-on SOC series covering Splunk SIEM log analysis end to end: raw log ingestion, custom field extraction, SPL-driven investigation, and IOC identification, across six different log sources. Closed out with a consolidated reference guide covering everything learned along the way.

## Reports

| # | Report | Headline Finding |
|---|--------|-------------------|
| 1 | [Analyzing DNS Logs Using Splunk SIEM](01-dns/README.md) | Clean baseline capture; field extraction and traffic profiling on ordinary DNS query activity |
| 2 | [Analyzing FTP Log Files Using Splunk SIEM](02-ftp/README.md) | One host generated ~94% of traffic; an anonymous session attempted to retrieve `.bash_history` |
| 3 | [Analyzing HTTP Logs Using Splunk SIEM](03-http/README.md) | A DirBuster directory brute-force scan and a Nessus scanner signature, both caught in the data |
| 4 | [Analyzing SSH Logs Using Splunk SIEM](04-ssh/README.md) | A vertical brute force and a horizontal subnet sweep, told apart using `dc()` |
| 5 | [Analyzing Tunnel Logs Using Splunk SIEM](05-tunnel/README.md) | 100% TEREDO tunneling traffic on its standard port, framed as a policy/visibility finding |
| 6 | [Analyzing SMTP Logs Using Splunk SIEM](06-smtp/README.md) | A blind command-injection probe (`sleep 5` timing payload) hiding in a mail envelope field |

## Reference Guide

[**Splunk SIEM Log Analysis: The Complete Reference**](07-guide/README.md) — a standalone guide consolidating everything across the six projects:

- SPL from zero to advanced, with the exact queries used across the series explained line by line
- A format reference for every log type covered (source type, raw fields, extracted fields)
- An IOC playbook: what to search for in each log type, why it matters, and where to start
- A findings recap across all six projects
- Cross-cutting takeaways that showed up more than once

## Structure

Each report folder is self-contained: a `README.md` write-up and a `media/` folder with the supporting screenshots, numbered in the order they appear in the report.

```
01-dns/
  README.md
  media/
02-ftp/
  README.md
  media/
...
07-guide/
  README.md
```
