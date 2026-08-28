# Analyzing SMTP Logs Using Splunk SIEM

*Mail Transfer Log Analysis, Custom Field Extraction, and Injection-Attempt Detection*

**Prepared By:** Awais Ahmed  
**Classification:** Educational Use  
**Series:** Splunk SIEM Log Analysis, Project 6 of 6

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
| **Report Title**   | Analyzing SMTP Logs Using Splunk SIEM                   |
| **Category**       | SOC : SIEM Log Analysis                                 |
| **Tool(s) Used**   | Splunk Enterprise (Search & Reporting, Field Extractor) |
| **Data Source**    | smtp.log.gz (raw mail transfer session events)          |
| **Classification** | Educational Use                                         |
| **Prepared By**    | Awais Ahmed                                             |

## 2. Executive Summary

This report documents the sixth project in the Splunk SIEM SOC series,
covering SMTP mail transfer log analysis. A raw SMTP session log was
ingested into Splunk Enterprise, structured with a seven-field custom
extraction, and then queried to profile mail traffic and response codes.
The capture contained 194 events from 11 internal hosts, one of which,
192.168.202.110, generated 57 percent of all traffic on its own. That
same host was also the source of the most significant finding in the
capture: a session whose envelope-sender field contained root+:"|sleep
5 #", a classic blind command-injection probe using a timing delay to
test whether the mail server executes attacker-supplied input.

SMTP is a plain-text, command-driven protocol, which makes it both easy
to parse and easy to abuse: header and envelope fields that are not
properly sanitized can become an injection point the same way a web form
parameter can. Structuring src_ip, dst_ip, and smtp_code as real fields
made it possible to separate routine bounce traffic from the one event
that actually mattered.

## 3. Objective

The exercise was designed to build and demonstrate the following skills:

- Ingest a raw SMTP session log into Splunk and assign an appropriate
  index and source type.

- Build a seven-field custom extraction (session_id, src_ip, src_port,
  dst_ip, dst_port, protocol, smtp_code) through Splunk's Field
  Extractor.

- Profile SMTP response codes to distinguish normal mail flow from
  rejected or malformed sessions.

- Classify sessions into success and failure outcomes using derived
  logic rather than raw codes alone.

- Identify which hosts were generating errors and investigate the raw
  content behind those errors.

- Recognize injection-style payloads hiding in mail envelope fields, and
  compile findings into a sequenced indicator summary.

## 4. Environment and Tools

|                          |                                              |
|--------------------------|----------------------------------------------|
| **Platform**             | Splunk Enterprise, local instance            |
| **Ingest Method**        | Add Data : Upload (file-based, smtp.log.gz)  |
| **Source Type**          | smtp (custom source type assigned at ingest) |
| **Host Field**           | Constant value, LAPTOP-QRAGDJQ9              |
| **Index**                | Default                                      |
| **Total Events Indexed** | 194 SMTP session events                      |

## 5. Methodology

### 5.1 Data Ingestion

The compressed smtp.log.gz file was onboarded through Splunk's guided
Add Data workflow. A custom source type named smtp was created, the host
was pinned to a constant value for the capture machine, and the index
was left at its default. The source type preview surfaced the standout
event of the entire report before ingestion even finished: an
envelope-sender value of root+:"|sleep 5 #" sitting inside an
otherwise ordinary-looking session.

![Figure 1](media/figure-01.png)

*Figure 1: Selecting the compressed smtp.log.gz source file; the previous upload is confirmed successful.*

![Figure 2](media/figure-02.png)

*Figure 2: Source type preview: event 1 already shows a sleep 5 command-injection payload in the envelope-sender field.*

![Figure 3](media/figure-03.png)

*Figure 3: Input settings: pinning the host field and default index for the upload.*

![Figure 4](media/figure-04.png)

*Figure 4: Final review of ingest settings: file, source type, host, and index.*

![Figure 5](media/figure-05.png)

*Figure 5: Confirmation that the SMTP log file was uploaded and indexed successfully.*

### 5.2 Initial Search and Scoping

A baseline search against the new source type returned 194 events, a
small enough capture to review directly alongside the structured
analysis. Most events were routine SMTP session lines: greetings,
envelope commands, and bounce notifications such as User unknown in
local recipient table, the kind of noise that makes the one injection
attempt easy to miss without deliberately searching for it.

![Figure 6](media/figure-06.png)

*Figure 6: Baseline search confirming all 194 SMTP events are indexed and searchable.*

### 5.3 Custom Field Extraction

Regular expression extraction was used to structure the SMTP event text.
Seven fields were defined against a sample bounce event: session_id,
src_ip, src_port, dst_ip, dst_port, protocol, and smtp_code. The sample
event used to build the extraction was itself a rejection, User unknown
in local recipient table with response code 550, which meant the
extraction was validated against a failure case from the start rather
than only a clean success.

![Figure 7](media/figure-07.png)

*Figure 7: Selecting the sample event: a 550 rejection for an unrecognized recipient.*

![Figure 8](media/figure-08.png)

*Figure 8: Choosing regular expression extraction for the unstructured SMTP event.*

![Figure 9](media/figure-09.png)

*Figure 9: Defining the src_ip field against the internal host address in the sample event.*

![Figure 10](media/figure-10.png)

*Figure 10: Defining the protocol field against a numeric marker in the log format.*

![Figure 11](media/figure-11.png)

*Figure 11: Defining the smtp_code field, with 550 captured as the sample value.*

![Figure 12](media/figure-12.png)

*Figure 12: The Save step naming the extraction fields, including smtp_code, before finishing.*

![Figure 13](media/figure-13.png)

*Figure 13: Extraction saved successfully and applied to source type smtp.*

|            |                                                       |                                 |
|------------|-------------------------------------------------------|---------------------------------|
| **Field**  | **Description**                                       | **Extraction Method**           |
| session_id | Unique identifier for the SMTP session                | Regex, highlighted sample value |
| src_ip     | Internal host originating the mail session            | Regex, highlighted sample value |
| src_port   | Client-side source port                               | Regex, highlighted sample value |
| dst_ip     | Mail server IP address                                | Regex, highlighted sample value |
| dst_port   | Server-side destination port (25)                     | Regex, highlighted sample value |
| protocol   | Numeric protocol marker embedded in the log format    | Regex, highlighted sample value |
| smtp_code  | SMTP server response code, where present in the event | Regex, highlighted sample value |

### 5.4 Response Code and Outcome Profiling

With smtp_code now a structured field, a frequency count showed the
spread of server responses across the capture. Only 78 of the 194 events
carried a response code at all, the rest being envelope or data lines
without one, and among those 78, successful codes (2xx) outnumbered
failures, but the failure codes were concentrated rather than evenly
spread.

![Figure 14](media/figure-14.png)

*Figure 14: SMTP response code frequency across the capture.*

|               |                                           |           |
|---------------|-------------------------------------------|-----------|
| **SMTP Code** | **Meaning**                               | **Count** |
| 221           | Service closing transmission channel      | 27        |
| 250           | Requested action completed (OK)           | 20        |
| 503           | Bad sequence of commands                  | 11        |
| 252           | Cannot verify user, will attempt delivery | 9         |
| 502           | Command not implemented                   | 9         |
| 550           | Mailbox unavailable / recipient rejected  | 2         |

Raw codes alone are not always the fastest way to read a capture, so a
derived outcome field grouped every coded event into a simple
success-or-failure classification.

![Figure 15](media/figure-15.png)

*Figure 15: Deriving a success/failure outcome field from the raw SMTP response codes.*

> **How this command works**
>
> ```spl
> index=* sourcetype="smtp" | eval result=case(smtp_code>=200 AND smtp_code<300,"Success",smtp_code>=400,"Failure") | stats count by result
> ```
>
> - **eval result=case(...)** Creates a new field,
>   result, whose value depends on conditions checked in order. eval
>   computes it per event; case() is the function that picks between
>   outcomes.
> - **smtp_code>=200 AND smtp_code<300,
>   "Success"** The first condition: if the code falls in the 200s,
>   label this event Success. case() stops here if this matches.
> - **smtp_code>=400, "Failure"** The second
>   condition, only checked if the first didn't match: any code 400 or above
>   is labeled Failure. Codes outside both ranges, like 3xx, are left
>   unlabeled.
> - **stats count by result** Counts how many events
>   landed in each label, turning the raw code table into a two-row
>   summary.

|                           |           |                                                            |
|---------------------------|-----------|------------------------------------------------------------|
| **Outcome**               | **Count** | **Note**                                                   |
| Success (2xx)             | 56        | Codes 200-299                                              |
| Failure (4xx/5xx)         | 22        | Codes 400 and above                                        |
| No response code captured | 116       | Envelope, header, and data lines without a server response |

### 5.5 Error and Anomaly Investigation

Filtering down to just the failure codes and breaking them out by source
host showed the errors were not evenly distributed: 192.168.202.110
alone accounted for half of all 22 failures, mostly 503 Bad sequence of
commands, the response an SMTP server gives when it receives commands
out of the expected order, which is exactly what a malformed or
hand-crafted injection attempt would trigger.

![Figure 16](media/figure-16.png)

*Figure 16: Failure codes broken out by source host: 192.168.202.110 accounts for half of all errors.*

> **How this command works**
>
> ```spl
> index=* sourcetype="smtp" | where smtp_code >= 400 | stats count by src_ip smtp_code | sort - count
> ```
>
> - **where smtp_code >= 400** A row-level filter,
>   keeps only events whose smtp_code is 400 or higher, discarding successes
>   and events with no code at all before any grouping happens.
> - **stats count by src_ip smtp_code** Groups by two
>   fields together, so the output shows exactly which host produced exactly
>   which error code, not just an overall count.
> - **sort - count** Descending sort, so the most
>   frequent host-and-code combination appears first.

|                 |               |           |
|-----------------|---------------|-----------|
| **Source IP**   | **SMTP Code** | **Count** |
| 192.168.202.110 | 503           | 10        |
| 192.168.202.140 | 502           | 5         |
| 192.168.204.45  | 502           | 4         |
| 192.168.202.110 | 550           | 1         |
| 192.168.202.138 | 503           | 1         |
| 192.168.202.138 | 550           | 1         |

That error concentration is what justified going back to the raw event
behind 192.168.202.110's traffic, which is where the sleep 5 payload
first surfaced during ingestion. Reviewing that session in full
confirmed it as a genuine injection attempt rather than a malformed but
benign address: the payload is syntactically a shell command, not an
email address, and it uses the sleep technique specifically because a
delayed response is how an attacker confirms command execution without
needing any visible output.

## 6. Findings

- 192.168.202.110 generated 111 of the 194 events in the capture,
  roughly 57 percent, making it by far the busiest SMTP client on the
  network.

- Of 78 events carrying a response code, 56 were successes and 22 were
  failures; the failures concentrated heavily on three hosts rather than
  spreading evenly.

- 192.168.202.110 alone accounted for 11 of the 22 failure events,
  mostly 503 Bad sequence of commands, an error consistent with
  malformed or adversarial input.

- A session from 192.168.202.110 contained a blind command-injection
  probe, root+:"|sleep 5 #", in its envelope-sender field, a
  timing-based technique for testing whether unsanitized input reaches a
  shell.

- A recipient local-part of nessus appeared in one session, a naming
  pattern also observed in the earlier HTTP report from this same
  environment, suggesting the same scanning activity may be present here
  too.

### 6.1 Indicators of Compromise

Compiled in the sequence they were identified through the investigation
above:

|                                 |                                                             |                                                                                                                          |
|---------------------------------|-------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------|
| **Indicator**                   | **Value**                                                   | **Confidence / Context**                                                                                                 |
| Command-injection probe         | Envelope-sender field containing root+:"|sleep 5 #"       | High; a time-delay (sleep 5) payload is a textbook blind command-injection test, not a malformed address                 |
| Source of the injection attempt | 192.168.202.110                                             | High; same host responsible for 57 percent of all SMTP traffic and the majority of 503 errors                            |
| Dominant source host            | 192.168.202.110 (111 of 194 events, ~57 percent)            | High; directly measured via stats count by src_ip                                                                        |
| Elevated error rate on one host | 192.168.202.110: 11 of 22 total failure events (50 percent) | Medium; consistent with malformed or adversarial input, including the injection attempt, being rejected by the server    |
| Possible scanner activity       | Recipient local-part "nessus" observed in one session       | Medium; consistent with the Nessus scanner signature also observed in the earlier HTTP report from this same environment |

## 7. Security Relevance

The techniques applied here map directly onto real mail-focused SOC
workflows:

- Response-code profiling is the SMTP equivalent of HTTP status-code
  analysis: a spike in 5xx codes from one host is a fast, reliable
  signal that something on that host is misbehaving or being tested
  against.

- Deriving a success/failure field with eval and case() is a reusable
  pattern for turning any protocol's raw response codes into an
  at-a-glance outcome, useful well beyond SMTP.

- Command-injection probes often hide in fields that look superficially
  like normal data, an email address, a username, a filename, which is
  why an elevated error rate on one host is worth pulling the raw events
  for, not just accepting the aggregate number.

- The sleep-based timing technique seen here generalizes to SQL
  injection, OS command injection, and server-side request forgery
  testing across many protocols, so recognizing the pattern in one log
  source helps spot it in others.

> **Analyst Note**
>
> 192.168.202.110 should be treated as the priority host in this
> capture. Its combination of dominant traffic volume, the highest error
> concentration, and the confirmed command-injection payload in one of its
> sessions makes it the clearest candidate for endpoint investigation,
> specifically what process generated that SMTP session and whether the
> injection attempt reached anything downstream capable of executing
> it.

## 8. Conclusion

This project closed out the ingestion-to-analysis workflow used across
the series with its clearest single finding: a structured seven-field
extraction turned a 194-line mail log into a data set where one host's
disproportionate error rate led directly to a genuine command-injection
attempt hiding in an envelope field. The eval and case() pattern used to
classify outcomes, and the where-then-group pattern used to isolate the
worst-offending host, are both reusable well beyond SMTP.

This is the sixth and final numbered report in the Splunk SIEM series. A
consolidated reference guide covering SPL syntax, log formats, and
indicators across all six projects follows next.
