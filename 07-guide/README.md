# Splunk SIEM Log Analysis: The Complete Reference

*SPL From Zero to Advanced, Log Formats, and an IOC Playbook Across Six Log Sources*

**Prepared By:** Awais Ahmed  
**Classification:** Educational Use  
**Series:** Splunk SIEM Log Analysis, Reference Guide

---

## Table of Contents

- [1. About This Guide](#1-about-this-guide)
- [2. SPL Reference: Zero to Advanced](#2-spl-reference-zero-to-advanced)
- [3. Log Format Reference](#3-log-format-reference)
- [4. IOC Playbook by Log Type](#4-ioc-playbook-by-log-type)
- [5. Findings Recap: All Six Projects](#5-findings-recap-all-six-projects)
- [6. Cross-Cutting Takeaways](#6-cross-cutting-takeaways)

---

## 1. About This Guide

|                       |                                                             |
|-----------------------|-------------------------------------------------------------|
| **Guide Title**       | Splunk SIEM Log Analysis: The Complete Reference            |
| **Category**          | SOC : SIEM Reference Guide                                  |
| **Covers**            | DNS, FTP, HTTP, SSH, Tunnel (TEREDO), and SMTP log analysis |
| **Companion Reports** | 6 individual practical reports, one per log source          |
| **Classification**    | Educational Use                                             |
| **Prepared By**       | Awais Ahmed                                                 |

This guide consolidates everything built across the six-project Splunk
SIEM series: DNS, FTP, HTTP, SSH, Tunnel, and SMTP log analysis. Rather
than repeating the walkthroughs already covered in the individual
reports, it is organized as a standalone reference: an SPL syntax
progression from basic searches to the multi-field and derived-field
techniques used across the series, a breakdown of what each log source
actually looks like on disk, a per-log-type playbook of what to search
for, and a recap of what each project actually found.

Read it top to bottom to learn the workflow, or jump straight to Section
4 for IOC hunting patterns during an actual investigation.

## 2. SPL Reference: Zero to Advanced

Every project in this series followed the same shape: scope the data,
structure it, then query it. The SPL below is organized in the order a
beginner should learn it, from a bare search to the multi-stage
pipelines used in the SSH and SMTP reports.

### 2.1 The Absolute Basics

Every SPL search starts by scoping which data to look at, then
optionally piping it through commands with the | (pipe) character. Each
command takes the output of the one before it.

```spl
index=* sourcetype="dns"
```

This alone returns every raw event matching that index and source type.
index=* means search all indexes; sourcetype="dns" narrows to events
tagged with that source type, exactly as assigned during ingestion in
every report in this series.

- index : which Splunk index to search. * means all indexes.

- sourcetype : the label assigned to a data source at ingest time (dns,
  ftp_logs, http, ssh, tunnel, smtp in this series).

- source : the literal file the data came from, useful when sourcetype
  alone is not specific enough (used in the HTTP and SMTP reports, e.g.
  source="http.log.gz").

- host : the machine the event claims to originate from, pinned to a
  constant value at ingest in every report here.

### 2.2 Filtering Events

Add conditions directly after the base search, or use the where command
for comparisons that need an operator like >= or <.

```spl
index=* sourcetype="ssh" action="failure"
```

```spl
index=* sourcetype="smtp" | where smtp_code >= 400
```

- field="value" directly in the search bar is the fastest filter, used
  for exact matches (action="failure", protocol="TEREDO").

- where is needed for numeric comparisons (>=, <, !=) and more complex
  boolean logic, since plain field=value only does equality.

- AND, OR, NOT combine conditions; AND is implicit when conditions are
  just written next to each other.

### 2.3 Shaping Output: table and fields

Once fields exist, table picks specific columns to display in a clean
grid, dropping everything else. This was used constantly once field
extraction was in place.

```spl
index=* sourcetype="tunnel" | table _time src_ip dst_ip dst_port
```

This is purely cosmetic, it does not filter or aggregate anything, just
controls which fields appear and in what order.

### 2.4 Aggregation: stats

```spl
stats is the single most-used command across this entire series. It collapses many events into summary rows using an aggregate function.
```

```spl
index=* sourcetype="http" | stats count by src_ip | sort - count
```

> **How this command works**
>
> ```spl
> stats count by src_ip | sort - count
> ```
>
> - **stats** Summarizes events instead of listing them
>   individually. Everything after it defines how.
> - **count** The most basic aggregate function: how
>   many events fall into each group.
> - **by src_ip** Defines the grouping. One output row
>   is produced per distinct src_ip value instead of one row per raw
>   event.
> - **sort - count** A separate command, piped in after
>   stats, that orders the summary rows. The leading minus means descending,
>   so the busiest IP appears first.

Other aggregate functions used or worth knowing:

|                             |                                                                    |                                                                                           |
|-----------------------------|--------------------------------------------------------------------|-------------------------------------------------------------------------------------------|
| **Function**                | **Purpose**                                                        | **Example From the Series**                                                               |
| count                       | Number of events in a group                                        | stats count by method (HTTP report)                                                       |
| dc(field)                   | Distinct count: unique values only, duplicates ignored             | stats dc(dst_ip) as unique_targets by src_ip (SSH report)                                 |
| sum(field) / avg(field)     | Total or average of a numeric field                                | Not used directly in this series, but standard for byte-count or duration fields          |
| values(field) / list(field) | All distinct or all raw values in a group, as a multi-value result | Useful for seeing every dst_ip a host touched in one row instead of a separate stats pass |

### 2.5 Multi-Field Grouping

```spl
stats accepts more than one field after by, and more than one aggregate before it. This is how session-level detail was reconstructed in the Tunnel report.
```

```spl
index=* sourcetype="tunnel" | stats count by src_ip dst_ip dst_port protocol state | sort - count
```

Each output row now represents one unique combination of all five fields
together, not one field at a time. This is the difference between "how
many events per source IP" and "how many events per exact
source-destination-port-protocol-state combination," a much
finer-grained question.

### 2.6 Distinct Counting for Scope Analysis

Combining count and dc() in the same stats call, both grouped by the
same field, is the pattern used twice in this series to tell a focused
attack apart from a broad sweep.

```spl
index=* sourcetype="ssh" | stats dc(dst_ip) as unique_targets count as attempts by src_ip | sort - unique_targets
```

A source with a high attempts count but a low unique_targets count is
hammering one system, a vertical brute force. A source with many
unique_targets and a modest attempts-per-target ratio is sweeping across
a network, a horizontal scan. This exact logic separated
192.168.202.141's brute force from the horizontal SSH sweep, and again
identified how widely three hosts spread their Teredo tunnel traffic.

### 2.7 Time-Based Analysis: timechart and bin

```spl
timechart buckets events into time windows and counts (or otherwise aggregates) them per bucket, turning a list of timestamps into a time series.
```

```spl
index=* sourcetype="ssh" action="failure" | timechart span=1h count
```

- span=1h sets the bucket width. Smaller spans (span=5m) reveal fine
  detail; larger ones (span=1d) reveal broad trends.

- timechart ... by src_ip splits each time bucket into one column per
  value of that field, producing a matrix rather than a single column,
  as used to confirm exactly which hour and which hosts drove the SSH
  brute-force spike.

- bin _time span=1h followed by stats is the manual equivalent of
  timechart, used once in the SSH report to bucket time before grouping
  by src_ip as well, when timechart's own by clause was not quite
  flexible enough for a three-way grouping.

### 2.8 Ranking Shortcuts: top and rare

```spl
top and rare are shorthand for a very common stats-and-sort pattern.
```

```spl
index=* sourcetype="http" | top src_ip
```

This is equivalent to stats count by src_ip | sort - count, but also
automatically computes a percent column, which is why it was used for
the HTTP and SMTP top-talker breakdowns instead of stats. rare does the
same thing in ascending order, surfacing the least common values, useful
for spotting a one-off anomaly buried under normal traffic.

### 2.9 Derived Fields: eval and case()

```spl
eval creates a new field computed from existing ones, entirely within the search itself, without needing a saved field extraction. case() is a function commonly used inside eval to assign a label based on multiple conditions, checked in order.
```

```spl
index=* sourcetype="smtp" | eval result=case(smtp_code>=200 AND smtp_code<300,"Success",smtp_code>=400,"Failure") | stats count by result
```

This is one of the most broadly useful patterns in the whole guide: any
protocol with numeric response or status codes (HTTP, SMTP, and many
others) can be collapsed into a simple outcome field this way, without
touching the underlying data or building a permanent extraction.

### 2.10 Field Extraction: rex and the Field Extractor

Every report in this series used Splunk's interactive Field Extractor
rather than hand-written regular expressions, but it is worth
understanding what it produces under the hood.

- The Field Extractor lets you highlight a value in one sample event and
  name it; Splunk then generalizes that selection into a regular
  expression capture group.

- Multiple fields highlighted on the same sample event are combined into
  a single regular expression with one capture group per field, saved
  under a name like EXTRACT_field1,field2,field3.

- The equivalent hand-written approach uses the rex command inline:
  index=* sourcetype="dns" | rex field=_raw
  "(?<fqdn>[a-zA-Z0-9.-]+\\[a-zA-Z]{2,})" extracts a field for a
  single search rather than saving it permanently.

- rex was used directly (not through the wizard) in the FTP report to
  pull an ftp_command value out of raw text on the fly: rex field=_raw
  "\b(?<ftp_command>USER|PASS|LIST|RETR|STOR|DELE|QUIT)\b".

> **Why validate across multiple events, not just
> one**
>
> A field extraction is built from a single sample event, but the
> generated regular expression is applied to every event of that source
> type. Always check the Validate step against several different events,
> not just the one used to build it, since real logs are rarely perfectly
> uniform and a pattern anchored too tightly on one event's spacing can
> silently fail to match others.

### 2.11 Anomaly Detection

Splunk includes a statistical anomalydetection command that flags
outlier values in a result set automatically, without a manually chosen
threshold.

```spl
index=* sourcetype="ftp" | timechart span=1h count | anomalydetection count
```

Run after a timechart, this flags any time bucket whose count is a
statistical outlier relative to the rest, which is how the FTP report
confirmed its entire capture sat in a single anomalous hour rather than
being spread evenly.

### 2.12 Quick Syntax Reference

|                  |                                                       |                                  |
|------------------|-------------------------------------------------------|----------------------------------|
| **Command**      | **Purpose**                                           | **Used In**                      |
| stats            | Aggregate events into summary rows                    | All six reports                  |
| where            | Row-level filter with comparison operators            | SMTP (smtp_code >= 400)         |
| eval             | Compute a new field from existing ones                | SMTP (success/failure outcome)   |
| case()           | Multi-branch conditional, used inside eval            | SMTP                             |
| timechart        | Bucket events into a time series                      | SSH, Tunnel                      |
| bin              | Manually bucket a field (usually _time) before stats | SSH                              |
| dc()             | Distinct count inside stats                           | SSH, Tunnel                      |
| top / rare       | Shorthand ranked frequency count with percent         | HTTP, SMTP                       |
| table            | Select and order specific fields for display          | Tunnel, general use              |
| rex              | Inline, one-off field extraction using a regex        | FTP (ftp_command), DNS reference |
| sort             | Order results; sort - field is descending             | All six reports                  |
| anomalydetection | Flag statistical outliers in a result set             | FTP                              |

## 3. Log Format Reference

Every source in this series arrived as a raw, unstructured text file and
had to be given a source type and a set of extracted fields before it
was truly searchable. This section documents what each one actually
looked like and what fields were built for it, as a quick lookup for the
next unfamiliar log source.

### 3.1 DNS

|                      |                                                  |
|----------------------|--------------------------------------------------|
| **Source Type**      | dns                                              |
| **Raw File**         | dns.log                                          |
| **Total Events**     | 422,130                                          |
| **Extracted Fields** | src_ip, src_port, dst_ip, dst_port, fqdn, record |

Raw events carried a query timestamp, a transaction identifier, the
client and resolver IP:port pair, the queried domain name, and a DNS
record type (A, PTR, and similar), all as plain space-separated text
with no field labels until extraction.

### 3.2 FTP

|                      |                                                                              |
|----------------------|------------------------------------------------------------------------------|
| **Source Type**      | ftp_logs                                                                     |
| **Raw File**         | ftp.log                                                                      |
| **Total Events**     | 5,796                                                                        |
| **Extracted Fields** | timestamp, source_ip, destination_ip, user (plus inline rex for ftp_command) |

Each event recorded a session identifier, client and server IP, the
authenticated (or anonymous) username, and the literal FTP command text,
STOR, DELE, RETR, USER, and so on, embedded directly in the message
rather than broken into its own field, which is why ftp_command was
pulled out with an inline rex rather than the field extraction wizard.

### 3.3 HTTP

|                      |                                                                      |
|----------------------|----------------------------------------------------------------------|
| **Source Type**      | http                                                                 |
| **Raw File**         | http.log.gz                                                          |
| **Total Events**     | Over 2,000,000 (875,160 in the 24-hour analysis window)              |
| **Extracted Fields** | src_ip, dst_ip, method, status (pass 1); src_port, dst_port (pass 2) |

The largest and messiest source in the series: full web-server access
log lines carrying client and server address, HTTP method, request URI,
status code, and a user-agent string. Two extraction passes were needed
because the initial pass only captured connection-and-outcome fields; a
second pass added transport-level ports once deeper traffic profiling
required them.

### 3.4 SSH

|                      |                                                                                 |
|----------------------|---------------------------------------------------------------------------------|
| **Source Type**      | ssh                                                                             |
| **Raw File**         | ssh.log                                                                         |
| **Total Events**     | 7,143                                                                           |
| **Extracted Fields** | time, session_id, src_ip, src_port, dst_ip, dst_port, action, traffic_direction |

The largest field set built in the series (eight fields from one
extraction). Raw events carried a session identifier, the client and
server address and port, an authentication outcome (failure,
undetermined, success), and a direction marker (INBOUND for every event
observed).

### 3.5 Tunnel (TEREDO)

|                      |                                                           |
|----------------------|-----------------------------------------------------------|
| **Source Type**      | tunnel                                                    |
| **Raw File**         | tunnel.log                                                |
| **Total Events**     | 280                                                       |
| **Extracted Fields** | time, src_ip, src_port, dst_ip, dst_port, protocol, state |

The smallest capture in the series. Events carried Tunnel:: prefixed
markers identifying both the protocol (TEREDO in every event observed)
and a session state (DISCOVER or CLOSE), alongside the usual address and
port pair. Destination port 3544, the standard Teredo port, corroborated
the protocol field independently.

### 3.6 SMTP

|                      |                                                                     |
|----------------------|---------------------------------------------------------------------|
| **Source Type**      | smtp                                                                |
| **Raw File**         | smtp.log.gz                                                         |
| **Total Events**     | 194                                                                 |
| **Extracted Fields** | session_id, src_ip, src_port, dst_ip, dst_port, protocol, smtp_code |

Mail transfer session lines: a session identifier, client and server
address and port, a numeric protocol marker, and, on many but not all
lines, a three-digit SMTP response code with its text reason (Recipient
address rejected, Bye, and similar). Only 78 of the 194 events carried a
response code at all, the rest being envelope or data lines without one.

> **The one workflow, six times**
>
> Regardless of the log source, the same five steps applied every time:
> upload the raw file through Add Data, assign a custom source type,
> confirm the source type preview shows sensible event breaks, build a
> field extraction with the Field Extractor using regular expression
> matching, then validate it against several sample events before saving.
> Learning this once means any new, unfamiliar log format can be brought
> into Splunk the same way.

## 4. IOC Playbook by Log Type

What to actually search for when a given log type is the one in front of
you. Each pattern below produced a real result somewhere in this series,
not a hypothetical.

### 4.1 DNS

|                                           |                                                    |                                                                                |
|-------------------------------------------|----------------------------------------------------|--------------------------------------------------------------------------------|
| **What to Look For**                      | **Why It Matters**                                 | **SPL Starting Point**                                                         |
| Abnormally high query count to one domain | DNS tunneling or beaconing malware                 | stats count by fqdn | sort - count                                            |
| Long or high-entropy domain names         | DGA (domain generation algorithm) beaconing        | Visual review of top fqdn results; flag unusually long or random-looking names |
| Spikes in NXDOMAIN or failed lookups      | Malware probing for a not-yet-registered C2 domain | stats count by record where record is a failure code                           |
| One source talking to many resolvers      | Possible DNS tunneling client or misconfiguration  | stats dc(dst_ip) by src_ip                                                     |

### 4.2 FTP

|                                                    |                                                                   |                                                                                      |
|----------------------------------------------------|-------------------------------------------------------------------|--------------------------------------------------------------------------------------|
| **What to Look For**                               | **Why It Matters**                                                | **SPL Starting Point**                                                               |
| STOR immediately followed by DELE on the same file | Anti-forensic upload-then-delete behavior                         | stats count by ftp_command; compare STOR and DELE volumes                            |
| Anonymous access to sensitive filenames            | Credential or history harvesting (.bash_history, similar)         | search "fail" OR "failed" OR "denied" | table _time source_ip destination_ip _raw |
| Unexpected file extensions in transfers            | Malware delivery or data exfiltration over an unencrypted channel | rex to extract file_ext from STOR/RETR commands, then stats count by file_ext        |
| One host dominating total session volume           | Automated or scripted transfer activity, not manual use           | stats count by source_ip | sort - count                                             |

### 4.3 HTTP

|                                             |                                                                                           |                                                                                              |
|---------------------------------------------|-------------------------------------------------------------------------------------------|----------------------------------------------------------------------------------------------|
| **What to Look For**                        | **Why It Matters**                                                                        | **SPL Starting Point**                                                                       |
| Elevated HEAD or OPTIONS request share      | Directory or file brute-forcing (DirBuster and similar)                                   | stats count by method | sort - count                                                        |
| High 404 rate relative to 200               | Path enumeration against a wordlist                                                       | stats count by status                                                                        |
| Scanner strings in unexpected fields        | Tool signatures (Nessus, sqlmap, and similar) sometimes land outside the user-agent field | Review raw events, not just structured fields, when a method or field value looks unfamiliar |
| Repeated hits on admin or config paths      | Direct targeting of sensitive endpoints                                                   | top limit=10 uri                                                                             |
| One source generating a large traffic share | Isolates the scanning host from background noise                                          | top src_ip                                                                                   |

### 4.4 SSH

|                                              |                                                             |                                                                                                       |
|----------------------------------------------|-------------------------------------------------------------|-------------------------------------------------------------------------------------------------------|
| **What to Look For**                         | **Why It Matters**                                          | **SPL Starting Point**                                                                                |
| High failure-to-success ratio                | Brute-force credential attack                               | eval-based outcome split, or stats count by action                                                    |
| All failures inside one narrow time window   | Automated tool firing in a tight loop, not manual mistyping | timechart span=1h count                                                                               |
| High attempts, low unique targets            | Vertical brute force: one host under sustained attack       | stats dc(dst_ip) as targets count as attempts by src_ip, then check the low-target, high-attempt rows |
| Low attempts per target, many unique targets | Horizontal sweep across a subnet                            | Same query, check the high-target rows instead                                                        |
| Successful logins from a known attacking IP  | Confirms whether a brute force actually succeeded           | Cross-reference the success set against the failure/sweep source list                                 |

### 4.5 Tunnel / Encapsulation Protocols

|                                        |                                                                                                        |                                                         |
|----------------------------------------|--------------------------------------------------------------------------------------------------------|---------------------------------------------------------|
| **What to Look For**                   | **Why It Matters**                                                                                     | **SPL Starting Point**                                  |
| Protocol field vs. known standard port | Corroborates or contradicts a claimed protocol                                                         | Compare protocol values against stats count by dst_port |
| Session state distribution             | Reveals whether tunnels are actually completing or just probing                                        | stats count by state                                    |
| High peer diversity from a single host | Possible unauthorized tunneling or C2 channel                                                          | stats dc(dst_ip) as destinations by src_ip              |
| Any tunneling protocol present at all  | Many organizations block Teredo, 6to4, and similar outright as policy, not just as an attack signature | stats count by protocol                                 |

### 4.6 SMTP

|                                                |                                                                              |                                                                                  |
|------------------------------------------------|------------------------------------------------------------------------------|----------------------------------------------------------------------------------|
| **What to Look For**                           | **Why It Matters**                                                           | **SPL Starting Point**                                                           |
| Shell-like syntax in envelope or header fields | Blind command-injection probe (timing payloads like sleep N are a signature) | Manual raw-event review; these rarely show up in aggregate stats                 |
| Error codes concentrated on one host           | That host is sending malformed or adversarial input                          | where smtp_code >= 400 | stats count by src_ip smtp_code                       |
| Scanner-pattern usernames in recipient fields  | Vulnerability scanner activity (nessus and similar naming)                   | Review recipient local-parts alongside other scanner evidence in the environment |
| One host far outweighing others in volume      | Same top-talker triage used across every other log type in this series       | top src_ip or stats count by src_ip                                              |

## 5. Findings Recap: All Six Projects

|             |                                                                                                                                                                                                                                                                            |
|-------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| **Project** | **Headline Finding**                                                                                                                                                                                                                                                       |
| 1. DNS     | Clean baseline: top queried domains mapped to ordinary consumer and OS services, no anomalous or high-entropy domains stood out. A skills demonstration in structuring DNS data rather than a live-incident capture.                                                       |
| 2. FTP     | 192.168.202.102 generated ~94% of traffic. STOR and DELE commands occurred in near-equal volume (upload-then-delete). An anonymous session attempted to retrieve .bash_history and was denied. Five .exe files were transferred.                                           |
| 3. HTTP    | 192.168.203.63 ran a DirBuster directory brute-force scan against 192.168.229.101, generating ~60% of all traffic and a ~74% 404 rate. A Nessus scanner signature appeared directly in the method field. /servlet/admin was the top-probed URI.                            |
| 4. SSH     | 71% of all events were failed logins, all inside a single one-hour window. 192.168.202.141 ran a vertical brute force (2,380 attempts, one target); roughly 49 other hosts ran a horizontal sweep across 17-48 targets each.                                               |
| 5. Tunnel  | 100% of traffic used TEREDO on its standard port (UDP 3544). Only 3 hosts generated all 280 events, reaching 81 distinct external peers. Session state split evenly DISCOVER/CLOSE with zero ESTABLISHED. Flagged as a policy/visibility finding, not confirmed malicious. |
| 6. SMTP    | A blind command-injection probe (sleep 5 timing payload) was found in an envelope-sender field, traced to 192.168.202.110, the same host responsible for 57% of traffic and half of all error responses.                                                                   |

## 6. Cross-Cutting Takeaways

- 192.168.202.110 appears as the dominant host in both the Tunnel and
  SMTP captures, worth flagging as a host to watch across data sources
  rather than treating each log type in isolation.

- The distinct-count pattern (dc() paired with count, grouped by the
  same field) generalizes across protocols: it separated a vertical from
  a horizontal SSH attack, and separately measured peer diversity in the
  Tunnel report. The same query shape applies to almost any
  source-versus-target scope question.

- Response and status code profiling is a repeated first-pass triage
  step: HTTP status codes and SMTP response codes were both collapsed
  into a success/failure view before deeper investigation, and the same
  approach applies to any protocol with numeric outcome codes.

- The most significant findings in this series (the FTP .bash_history
  attempt, the SMTP injection probe) were both low-frequency events, one
  or two occurrences out of thousands of lines, found by searching
  explicitly for failure or error keywords rather than by volume alone.
  High volume flags where to look; it rarely is the finding itself.

- Scanner and tool signatures do not always land where expected:
  DirBuster showed up in a user-agent, but NESSUS showed up directly in
  an HTTP method field and again as a recipient local-part in SMTP.
  Raw-event review alongside structured fields remains necessary.

- Every ingestion in the series followed the same five-step shape
  (Section 3), which is the actual transferable skill: the ability to
  bring an unfamiliar log format into Splunk and make it queryable, not
  memorized facts about any one protocol.

> **Closing note**
>
> This guide, together with the six individual reports, covers the full
> Splunk SIEM log analysis series: DNS, FTP, HTTP, SSH, Tunnel, and SMTP.
> The workflow, SPL patterns, and IOC playbook above are written to
> generalize to any new log source encountered afterward, which was the
> actual goal of building six of these rather than one.
