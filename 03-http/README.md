# Analyzing HTTP Logs Using Splunk SIEM

*Web Traffic Log Analysis, Custom Field Extraction, and Reconnaissance Detection*

**Prepared By:** Awais Ahmed  
**Classification:** Educational Use  
**Series:** Splunk SIEM Log Analysis, Project 3 of 6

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
| **Report Title**   | Analyzing HTTP Logs Using Splunk SIEM                   |
| **Category**       | SOC : SIEM Log Analysis                                 |
| **Tool(s) Used**   | Splunk Enterprise (Search & Reporting, Field Extractor) |
| **Data Source**    | http.log.gz (raw web server access events)              |
| **Classification** | Educational Use                                         |
| **Prepared By**    | Awais Ahmed                                             |

## 2. Executive Summary

This report documents the third project in a six-part Splunk SIEM SOC
series, covering HTTP log analysis. A raw web server access log was
ingested into Splunk Enterprise, structured with two passes of custom
field extraction, and then queried to profile web traffic across the
captured environment. This was the richest project in the series so far:
the data contained clear evidence of active reconnaissance against a web
server, a directory brute-force sweep carried out with the tool
DirBuster, a vulnerability-scanner signature (NESSUS) captured directly
in the HTTP method field, and a heavily skewed traffic pattern in which
a single host generated roughly 60 percent of all web requests.

HTTP logs are one of the most direct sources for spotting web
application attacks in progress: automated scanning tools leave
distinctive fingerprints in the method, status code, and URI fields long
before any exploitation succeeds, which is exactly what this exercise
was able to surface.

## 3. Objective

The exercise was designed to build and demonstrate the following skills:

- Ingest a large, file-based HTTP access log into Splunk and assign an
  appropriate index and source type.

- Use SPL to scope and statistically summarize web traffic at scale,
  over two million raw events.

- Build custom field extractions across two passes (src_ip, dst_ip,
  method, status, then src_port, dst_port) through Splunk's Field
  Extractor.

- Profile HTTP method and status code distributions to distinguish
  normal browsing from automated scanning.

- Identify the specific source of reconnaissance activity and the tool
  signatures it left behind.

## 4. Environment and Tools

|                          |                                                                                                  |
|--------------------------|--------------------------------------------------------------------------------------------------|
| **Platform**             | Splunk Enterprise, local instance                                                                |
| **Ingest Method**        | Add Data : Upload (file-based, http.log.gz)                                                      |
| **Source Type**          | http (custom source type assigned at ingest)                                                     |
| **Host Field**           | Constant value, LAPTOP-QRAGDJQ9                                                                  |
| **Index**                | Default                                                                                          |
| **Total Events Indexed** | Over 2,000,000 HTTP events; 875,160 events fell in the 24-hour window used for detailed analysis |

## 5. Methodology

### 5.1 Data Ingestion

The compressed http.log.gz file was onboarded through Splunk's guided
Add Data workflow. A custom source type named http was created and
saved, the host was pinned to a constant value for the capture machine,
and the index was left at its default. The source type preview confirmed
request fields such as client and server address, HTTP method, URI,
status code, and user agent were present in each raw event before
indexing.

![Figure 1](media/figure-01.png)

*Figure 1: Selecting the compressed http.log.gz source file for upload.*

![Figure 2](media/figure-02.png)

*Figure 2: Source type preview showing parsed HTTP request events before indexing.*

![Figure 3](media/figure-03.png)

*Figure 3: Input settings: pinning the host field and default index for the upload.*

![Figure 4](media/figure-04.png)

*Figure 4: Final review of ingest settings: file, source type, host, and index.*

![Figure 5](media/figure-05.png)

*Figure 5: Confirmation that the HTTP log file was uploaded and indexed successfully.*

### 5.2 Initial Search and Scoping

A baseline search against the new source type returned over two million
indexed HTTP events. Even before any field extraction, scrolling through
the raw events surfaced a pattern worth flagging immediately: a run of
HEAD requests from a single client, each targeting a different,
unrelated path, most returning 404, with a user agent string identifying
the tool DirBuster.

![Figure 6](media/figure-06.png)

*Figure 6: Baseline search against the new http source type, returning over two million events.*

![Figure 7](media/figure-07.png)

*Figure 7: Raw events already show a DirBuster-attributed request sweeping unrelated paths, most returning 404.*

### 5.3 Custom Field Extraction

As with the earlier projects, regular expression extraction was used to
structure the unstructured HTTP event text. In the first pass, four
fields were defined against a sample event: src_ip, dst_ip, method, and
status, each generalized by Splunk into a matching regex pattern,
validated across the sampled events, and saved as a single combined
extraction.

![Figure 8](media/figure-08.png)

*Figure 8: Choosing regular expression extraction for the unstructured HTTP event.*

![Figure 9](media/figure-09.png)

*Figure 9: Highlighting the client address in the sample event to define the src_ip field.*

![Figure 10](media/figure-10.png)

*Figure 10: Defining the method field against the HTTP verb in the sample event.*

![Figure 11](media/figure-11.png)

*Figure 11: Defining the status field against the HTTP response code in the sample event.*

![Figure 12](media/figure-12.png)

*Figure 12: Reviewing the saved extraction: EXTRACT_src_ip, dst_ip, method, status, applied to source type http.*

![Figure 13](media/figure-13.png)

*Figure 13: First extraction pass saved successfully.*

A second extraction pass was run against the same source type to add
transport-layer detail, defining src_port and dst_port so that
individual client sessions and target services could be distinguished,
not just the endpoint IP addresses.

![Figure 14](media/figure-14.png)

*Figure 14: Second extraction pass: defining the src_port field against the client-side port.*

![Figure 15](media/figure-15.png)

*Figure 15: Second extraction pass: defining the dst_port field, confirming port 80 as the web service.*

|           |                                             |                                                          |
|-----------|---------------------------------------------|----------------------------------------------------------|
| **Field** | **Description**                             | **Extraction Method**                                    |
| src_ip    | Client IP address issuing the HTTP request  | Regex, highlighted sample value                          |
| dst_ip    | Web server IP address receiving the request | Regex, highlighted sample value                          |
| method    | HTTP method used (GET, POST, HEAD, etc.)    | Regex, highlighted sample value                          |
| status    | HTTP response status code                   | Regex, highlighted sample value                          |
| src_port  | Client-side source port                     | Regex, highlighted sample value (second extraction pass) |
| dst_port  | Server-side destination port                | Regex, highlighted sample value (second extraction pass) |

### 5.4 Traffic and Behavior Profiling

With source_ip, method, and status now structured fields, a scoped
search over a 24-hour window (875,160 events) was used for detailed
statistical analysis. Re-examining the raw events for that window
confirmed the DirBuster sweep observed earlier was not an isolated
request but a sustained scan: hundreds of sequential HEAD requests from
192.168.203.63 against 192.168.229.101 on port 80, working through a
wordlist of unrelated directory and file names, almost all returning 404
Not Found.

![Figure 16](media/figure-16.png)

*Figure 16: Scoped 24-hour search: repeated DirBuster-attributed HEAD requests against a wordlist of paths, each returning 404.*

A method-frequency query confirmed the scale of this behavior: HEAD was
the single most common HTTP method in the entire capture, ahead of GET
and POST. Buried further down the same result set was a method value of
NESSUS, thirteen events where a vulnerability-scanner signature was
captured directly in the field Splunk would otherwise expect to hold a
standard HTTP verb.

![Figure 17](media/figure-17.png)

*Figure 17: HTTP method frequency: HEAD dominates, and a NESSUS scanner signature appears in the method field.*

|                                  |                   |                                                              |
|----------------------------------|-------------------|--------------------------------------------------------------|
| **Method**                       | **Count**         | **Note**                                                     |
| HEAD                             | 509,476           | Dominant method; consistent with automated probing           |
| GET                              | 205,142           | Standard page and resource requests                          |
| POST                             | 122,432           | Includes the observed /login submission                      |
| OPTIONS / DELETE / CONNECT / PUT | < 2,000 combined | Low-volume, mixed methods                                    |
| NESSUS                           | 13                | Vulnerability-scanner signature captured in the method field |

A status code breakdown showed 404 responses accounted for roughly 74
percent of all traffic in the window, an unusually high error rate for
legitimate browsing and consistent with a brute-force sweep generating
large numbers of not-found responses.

![Figure 18](media/figure-18.png)

*Figure 18: Status code distribution: 404 responses make up roughly three-quarters of all traffic.*

|                       |                 |                      |
|-----------------------|-----------------|----------------------|
| **Status**            | **Count**       | **Share of Traffic** |
| 404 Not Found         | 647,710         | ~74 percent          |
| 200 OK                | 166,396         | ~19 percent          |
| 400 / 403 / 401       | 13,395 combined | ~1.5 percent         |
| 302 / 303 / 304 / 301 | 9,945 combined  | ~1.1 percent         |

The top requested URIs confirmed two distinct patterns side by side:
probing of an administrative endpoint (/servlet/admin), and a long tail
of one-off DirBuster wordlist paths, none of which correspond to real
resources on the server.

![Figure 19](media/figure-19.png)

*Figure 19: Top requested URIs: an administrative endpoint leads, alongside DirBuster wordlist paths.*

|                                                             |           |                                          |
|-------------------------------------------------------------|-----------|------------------------------------------|
| **URI**                                                     | **Count** | **Note**                                 |
| /servlet/admin                                              | 23        | Top-hit path; an administrative endpoint |
| /servicesNS/nobody/.../nav/default (multiple)               | 3-9 each  | Splunk REST API namespace paths          |
| /19233_wallpaper150/, /cars_popular/, /Big Collection of... | 1 each    | DirBuster wordlist entries, all 404      |

Finally, ranking source IPs by request volume confirmed the scale of the
imbalance: 192.168.203.63, the same host attributed to the DirBuster
scan, accounted for roughly 60 percent of all HTTP requests captured in
the window, far ahead of any other client.

![Figure 20](media/figure-20.png)

*Figure 20: Top source IPs by request volume: the scanning host accounts for roughly 60 percent of all traffic.*

## 6. Findings

- 192.168.203.63 conducted a sustained directory brute-force scan
  against 192.168.229.101 on port 80 using DirBuster, generating
  hundreds of sequential HEAD requests against a wordlist of unrelated
  paths.

- The same host accounted for roughly 60 percent of all HTTP traffic in
  the analyzed window, making it the single largest contributor to the
  capture by a wide margin.

- A vulnerability-scanner signature (NESSUS) appeared directly in the
  HTTP method field, indicating automated scanning activity distinct
  from the DirBuster sweep.

- 404 responses made up approximately 74 percent of all traffic, an
  error rate consistent with brute-force path enumeration rather than
  normal use.

- /servlet/admin was the single most-requested URI in the capture,
  indicating direct probing of an administrative interface alongside the
  broader directory sweep.

|                       |                    |                       |                                                                                                   |
|-----------------------|--------------------|-----------------------|---------------------------------------------------------------------------------------------------|
| **Source IP**         | **Destination IP** | **Tool Signature**    | **Behavior**                                                                                      |
| 192.168.203.63        | 192.168.229.101:80 | DirBuster-0.12        | Sequential HEAD requests against a wordlist of directory and file names, almost all returning 404 |
| Unspecified client(s) | Web server         | NESSUS (method field) | Vulnerability-scanner traffic captured directly in the HTTP method field                          |

## 7. Security Relevance

The techniques applied here map directly onto real web-facing SOC
workflows:

- Method and status code distributions are a fast first-pass signal: an
  unusual skew toward HEAD requests and 404 responses is one of the most
  reliable indicators of automated directory or file enumeration.

- Top-talker analysis by source_ip immediately isolates which host is
  responsible for a traffic spike, turning an abstract volume anomaly
  into a specific IP to investigate or block.

- Scanner and tool signatures sometimes appear in unexpected fields, as
  with NESSUS showing up in the method field here, which is why
  raw-event review alongside structured field analysis still matters.

- Top-URI analysis surfaces targeted probing of sensitive endpoints,
  such as administrative panels, that would be diluted out of a purely
  volumetric view of the traffic.

> **Analyst Note**
>
> 192.168.203.63 should be treated as the priority host in this
> capture. It is responsible for both the DirBuster sweep and the majority
> of overall traffic volume, and its activity against /servlet/admin and
> other administrative paths warrants correlation against authentication
> and application logs for 192.168.229.101 to confirm whether any
> enumeration attempt succeeded.

## 8. Conclusion

This project handled the largest and most complex log source in the
series so far, over two million raw HTTP events, and demonstrated that
field extraction and statistical summarization scale well beyond small
captures. Structuring src_ip, dst_ip, method, status, and both port
fields turned a firehose of web traffic into a small set of queries that
isolated a single scanning host, quantified its impact on overall
traffic, and identified the specific tools it used. The DirBuster sweep
and the NESSUS signature are textbook reconnaissance indicators, and
finding them here is a direct demonstration of why HTTP log analysis is
a core SOC skill.

This is the third report in a six-part Splunk SIEM series; the next
report applies the same workflow to SSH log analysis.
