# Analyzing DNS Logs Using Splunk SIEM

*DNS Query and Response Log Analysis, Custom Field Extraction, and Traffic Triage*

**Prepared By:** Awais Ahmed  
**Classification:** Educational Use  
**Series:** Splunk SIEM Log Analysis, Project 1 of 6

---

## Table of Contents

- [1. Report Details](#1-report-details)
- [2. Executive Summary](#2-executive-summary)
- [3. Objective](#3-objective)
- [4. Environment and Tools](#4-environment-and-tools)
- [5. Methodology](#5-methodology)
- [6. Findings](#6-findings)
- [7. Security Relevance](#7-security-relevance)
- [8. Conclusion](#8-conclusion)

---

## 1. Report Details

|                    |                                                         |
|--------------------|---------------------------------------------------------|
| **Report Title**   | Analyzing DNS Logs Using Splunk SIEM                    |
| **Category**       | SOC : SIEM Log Analysis                                 |
| **Tool(s) Used**   | Splunk Enterprise (Search & Reporting, Field Extractor) |
| **Data Source**    | dns.log (raw DNS query and response events)             |
| **Classification** | Educational Use                                         |
| **Prepared By**    | Awais Ahmed                                             |

## 2. Executive Summary

This report documents a hands-on Splunk SIEM exercise focused on DNS log
analysis, the first project in a six-part SOC series covering DNS, FTP,
HTTP, SSH, tunneling, and SMTP log sources. A raw DNS log file was
ingested into Splunk Enterprise, indexed, and searched, after which
custom fields were extracted from the unstructured event data using
Splunk's interactive Field Extractor. The resulting structured fields
were then used to summarize DNS query activity across the captured
traffic, surfacing the most frequently queried domains and the
underlying source and destination communication pairs.

DNS is one of the earliest and most valuable log sources a SOC analyst
works with: nearly every action on a network, benign or malicious,
begins with a name resolution request. Structuring raw DNS logs into
searchable fields is a foundational SIEM skill because it turns a wall
of text into data that can be filtered, counted, and correlated, which
is exactly what this exercise practices.

## 3. Objective

The exercise was designed to build and demonstrate the following skills:

- Ingest a raw, file-based log source into Splunk and correctly assign
  an index and source type.

- Use Splunk's Search Processing Language (SPL) to query and filter raw
  DNS events.

- Build custom field extractions from unstructured log text using
  regular expressions, without hand-writing regex from scratch.

- Validate and save an extraction so the new fields persist for the
  source type.

- Use the extracted fields to answer analyst-relevant questions: which
  domains are being queried most, and which hosts are talking to which
  resolvers.

## 4. Environment and Tools

|                          |                                             |
|--------------------------|---------------------------------------------|
| **Platform**             | Splunk Enterprise, local instance           |
| **Ingest Method**        | Add Data : Upload (file-based, dns.log)     |
| **Source Type**          | dns (custom source type assigned at ingest) |
| **Host Field**           | Constant value, LAPTOP-QRAGDJQ9             |
| **Index**                | Default                                     |
| **Total Events Indexed** | 422,130 DNS events                          |

## 5. Methodology

### 5.1 Data Ingestion

The raw dns.log file was onboarded through Splunk's guided “Add Data”
workflow rather than a forwarder, appropriate for a single static
capture file. The source file was selected, the source type was set to a
custom dns type so future searches could target it directly, the host
was pinned to a constant value representing the capture machine, and the
index was left at its default. After review, the upload completed
successfully, indexing 422,130 individual DNS events.

![Figure 1](media/figure-01.png)

*Figure 1: Selecting the dns.log source file in Splunk's Add Data workflow.*

![Figure 2](media/figure-02.png)

*Figure 2: Setting the source type and previewing parsed DNS events before indexing.*

![Figure 3](media/figure-03.png)

*Figure 3: Final review of ingest settings: file, source type, host, and index.*

![Figure 4](media/figure-04.png)

*Figure 4: Confirmation that the DNS log file was uploaded and indexed successfully.*

### 5.2 Initial Search and Query Scoping

With the data indexed, the first search confirmed the events were
queryable by source type alone (sourcetype="dns"), returning the full
422,130-event set. A second, more targeted SPL query added a regex
filter against the raw event text to isolate DNS query and response
records specifically, narrowing the working set to 1,432 events for
closer inspection during field extraction.

![Figure 5](media/figure-05.png)

*Figure 5: Baseline search confirming all 422,130 DNS events are indexed and searchable.*

![Figure 6](media/figure-06.png)

*Figure 6: Regex-filtered search narrowing the event set to DNS query and response records for analysis.*

### 5.3 Custom Field Extraction

Raw DNS events are unstructured text, so none of the values inside them
(IP addresses, ports, queried domain, record type) exist as searchable
fields by default. Splunk's interactive Field Extractor was used to fix
this: a sample event was selected, regular expression was chosen as the
extraction method over delimiter-based extraction (since the raw event
is not consistently delimited), and each value of interest was
highlighted directly in the sample event and named. This was repeated
for six fields, with Splunk generalizing each highlighted selection into
a regex pattern automatically.

![Figure 7](media/figure-07.png)

*Figure 7: Choosing regular expression extraction over delimiter-based extraction for the unstructured DNS event.*

![Figure 8](media/figure-08.png)

*Figure 8: Highlighting a source port value in the sample event to define the src_port field.*

![Figure 9](media/figure-09.png)

*Figure 9: All six fields defined against the sample event: src_ip, src_port, dst_ip, dst_port, fqdn, and record.*

![Figure 10](media/figure-10.png)

*Figure 10: Validating the extraction: each field is highlighted consistently across sampled events.*

![Figure 11](media/figure-11.png)

*Figure 11: Reviewing the generated extraction name, owner, app scope, and the combined regular expression before saving.*

![Figure 12](media/figure-12.png)

*Figure 12: Extraction saved successfully and applied to source type dns.*

|           |                                         |                                 |
|-----------|-----------------------------------------|---------------------------------|
| **Field** | **Description**                         | **Extraction Method**           |
| src_ip    | Source IP address issuing the DNS query | Regex, highlighted sample value |
| src_port  | Source port used for the query          | Regex, highlighted sample value |
| dst_ip    | Destination IP address (DNS resolver)   | Regex, highlighted sample value |
| dst_port  | Destination port (53 : DNS)             | Regex, highlighted sample value |
| fqdn      | Fully qualified domain name queried     | Regex, highlighted sample value |
| record    | DNS record type returned (A, PTR, etc.) | Regex, highlighted sample value |

### 5.4 Post-Extraction Analysis

Once the fields were saved against the dns source type, they were
available to every subsequent search without re-extraction. A stats
query grouped events by the new fqdn field to identify the most
frequently queried domains across the capture window, and a second query
built a table of source IP, source port, destination IP, and destination
port to lay out the underlying communication pairs behind the DNS
traffic.

![Figure 13](media/figure-13.png)

*Figure 13: stats count by fqdn: ranking domains by DNS query volume.*

![Figure 14](media/figure-14.png)

*Figure 14: fqdn and src_ip broken out with count and percent of total traffic.*

![Figure 15](media/figure-15.png)

*Figure 15: Extracted fields used to table source and destination IP : port pairs for every DNS event.*

## 6. Findings

The captured traffic reflects normal endpoint background activity rather
than an active incident: the top queried domains map cleanly to consumer
applications and OS services rather than unfamiliar or algorithmically
generated names.

|                                      |                         |                                      |
|--------------------------------------|-------------------------|--------------------------------------|
| **Domain (fqdn)**                    | **Approx. Query Count** | **Likely Purpose**                   |
| gu.spotify.com                       | ~18,500                 | Music streaming (background service) |
| 1010ab.ipd.microsoft.com             | ~7,400                  | Windows telemetry : update pinging   |
| mtalk.google.com                     | High                    | Google push messaging                |
| www.apple.com / *.icloud.com        | Moderate                | Apple device sync and updates        |
| *.facebook.com                      | Moderate                | Social media background activity     |
| local reverse lookups (in-addr.arpa) | Frequent                | Local network PTR resolution         |

No newly-observed, high-entropy, or clearly suspicious domains stood out
in the top query counts, and the source-to-destination pairing showed a
small, consistent set of resolvers rather than DNS traffic spread across
many external destinations, which is itself a useful baseline
observation.

## 7. Security Relevance

Structured DNS fields like the ones built here are what make several
common detections and hunts practical in the first place:

- DNS tunneling and data exfiltration: unusually long or high-entropy
  fqdn values, or an abnormal count of queries to a single domain, both
  depend on fqdn being a real field rather than buried text.

- Domain Generation Algorithm (DGA) detection: ranking and eyeballing
  fqdn frequency, as done in Section 5.4, is the same first step used to
  spot DGA beaconing at scale.

- Beaconing and C2 identification: pairing src_ip and dst_ip over time
  turns a raw log into a communication graph an analyst can pivot on.

- NXDOMAIN and record-type anomalies: because record is now its own
  field, filtering for failed or unusual resolution types becomes a
  single search rather than a manual read-through.

> **Analyst Note**
>
> Field extraction is not just a Splunk mechanics exercise, it is what
> converts a log into an investigable data set. A SOC analyst who can turn
> any unstructured source into clean fields on demand is far less
> dependent on prebuilt parsers and can respond to new or unusual log
> formats during an active investigation.

## 8. Conclusion

This exercise walked through the full lifecycle of a raw log source in
Splunk: ingesting a DNS capture file, scoping it with SPL, and
extracting durable custom fields through the Field Extractor rather than
hand-built regex. The resulting fields, src_ip, src_port, dst_ip,
dst_port, fqdn, and record, turned an otherwise opaque DNS log into a
data set that supports the kind of frequency analysis and pairing used
in real DNS-based threat hunting. The traffic observed in this capture
was consistent with normal endpoint activity, but the same workflow
applies directly to hunting for DNS tunneling, DGA beaconing, and
anomalous resolver activity in a live environment.

This is the first report in a six-part Splunk SIEM series; subsequent
reports will apply the same ingestion-to-analysis workflow to FTP, HTTP,
SSH, tunneling, and SMTP log sources.
