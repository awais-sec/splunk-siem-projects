# Analyzing SSH Logs Using Splunk SIEM

*Authentication Log Analysis, Custom Field Extraction, and Brute-Force Detection*

**Prepared By:** Awais Ahmed  
**Classification:** Educational Use  
**Series:** Splunk SIEM Log Analysis, Project 4 of 6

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
| **Report Title**   | Analyzing SSH Logs Using Splunk SIEM                    |
| **Category**       | SOC : SIEM Log Analysis                                 |
| **Tool(s) Used**   | Splunk Enterprise (Search & Reporting, Field Extractor) |
| **Data Source**    | ssh.log (raw SSH authentication events)                 |
| **Classification** | Educational Use                                         |
| **Prepared By**    | Awais Ahmed                                             |

## 2. Executive Summary

This report documents the fourth project in a six-part Splunk SIEM SOC
series, covering SSH authentication log analysis. A raw SSH log was
ingested into Splunk Enterprise, structured with an eight-field custom
extraction, and then queried to profile authentication activity. The
data showed a textbook SSH brute-force pattern: roughly 71 percent of
all 7,143 events were failed logins, every one of those failures landed
inside a single one-hour window, and the traffic split cleanly into two
distinct attacker behaviors, one host hammering a single target
thousands of times, and dozens of other hosts each spreading a smaller
number of attempts across many different targets.

SSH is the protocol most internal systems expose for remote
administration, which makes its logs one of the highest-value sources
for catching credential attacks before they succeed. Structuring action,
src_ip, and dst_ip as real fields turned a flat authentication log into
a data set that could answer exactly the questions a SOC analyst needs
answered: who is attacking, who is being targeted, when, and how.

## 3. Objective

The exercise was designed to build and demonstrate the following skills:

- Ingest a raw SSH authentication log into Splunk and assign an
  appropriate index and source type.

- Build an eight-field custom extraction (time, session_id, src_ip,
  src_port, dst_ip, dst_port, action, traffic_direction) through
  Splunk's Field Extractor.

- Profile authentication outcomes to separate normal access from
  brute-force behavior.

- Use time-bucketed analysis to confirm whether suspicious activity is a
  sustained pattern or a short, concentrated burst.

- Distinguish a concentrated, single-target brute force from a
  distributed, many-target scan using the same field set.

- Compile the resulting indicators into a single, sequenced IOC summary
  suitable for hand-off.

## 4. Environment and Tools

|                          |                                             |
|--------------------------|---------------------------------------------|
| **Platform**             | Splunk Enterprise, local instance           |
| **Ingest Method**        | Add Data : Upload (file-based, ssh.log)     |
| **Source Type**          | ssh (custom source type assigned at ingest) |
| **Host Field**           | Constant value, LAPTOP-QRAGDJQ9             |
| **Index**                | Default                                     |
| **Total Events Indexed** | 7,143 SSH authentication events             |

## 5. Methodology

### 5.1 Data Ingestion

The ssh.log file was onboarded through Splunk's guided Add Data
workflow. A custom source type named ssh was created and saved, the host
was pinned to a constant value for the capture machine, and the index
was left at its default. The source type preview already showed failed
logins against usernames such as Debian-tomcat6 and Debian-tomcat8, an
early signal that this capture would contain more than routine traffic.

![Figure 1](media/figure-01.png)

*Figure 1: Selecting the ssh.log source file; the previous upload is confirmed successful.*

![Figure 2](media/figure-02.png)

*Figure 2: Source type preview: failed logins against system service accounts are visible before indexing even completes.*

![Figure 3](media/figure-03.png)

*Figure 3: Input settings: pinning the host field and default index for the upload.*

![Figure 4](media/figure-04.png)

*Figure 4: Final review of ingest settings: file, source type, host, and index.*

![Figure 5](media/figure-05.png)

*Figure 5: Confirmation that the SSH log file was uploaded and indexed successfully.*

### 5.2 Initial Search and Scoping

A baseline search against the new source type returned 7,143 SSH events.
Scrolling the raw results surfaced repeated INBOUND failure entries
against Debian service accounts from a handful of source addresses, the
same pattern flagged during ingestion, now visible at scale.

![Figure 6](media/figure-06.png)

*Figure 6: Baseline search confirming all 7,143 SSH events are indexed and searchable.*

![Figure 7](media/figure-07.png)

*Figure 7: Raw events show repeated INBOUND failures against Debian service accounts from a small set of sources.*

### 5.3 Custom Field Extraction

Regular expression extraction was used to structure the SSH event text,
the same method applied in the earlier projects. Eight fields were
defined against a single sample event: time, session_id, src_ip,
src_port, dst_ip, dst_port, action, and traffic_direction. This is the
largest field set built in the series so far, so it is worth walking
through what Splunk actually produced.

![Figure 8](media/figure-08.png)

*Figure 8: Choosing regular expression extraction for the unstructured SSH event.*

![Figure 9](media/figure-09.png)

*Figure 9: Defining the src_ip field against the client address in the sample event.*

![Figure 10](media/figure-10.png)

*Figure 10: Defining the action field against the authentication outcome in the sample event.*

![Figure 11](media/figure-11.png)

*Figure 11: Defining the traffic_direction field, confirming INBOUND as the connection direction.*

> **How this command works**
>
> ```spl
> EXTRACT_time,session_id,src_ip,src_port,dst_ip,dst_port,action,traffic_direction
> ```
>
> - **EXTRACT_** Splunk's naming convention for a
>   field-extraction stanza; everything after the underscore just labels
>   which fields it produces.
> - **time, session_id, ...** The eight field names,
>   listed in the order they appear in each raw event, exactly as
>   highlighted in the sample.
> - **(regex, not shown)** Behind this name, Splunk
>   generated one combined regular expression with a capture group per
>   field, anchored on the literal spacing and punctuation between values in
>   the sample event.

In practice this means the eight highlighted selections were stitched
into a single pattern rather than eight separate ones, which is why
validating the extraction across multiple sample events, not just the
one it was built from, matters: it confirms the spacing Splunk anchored
on is consistent across the whole log, not just the one line used to
build it.

![Figure 12](media/figure-12.png)

*Figure 12: Reviewing the saved extraction and its generated regular expression before committing.*

![Figure 13](media/figure-13.png)

*Figure 13: Extraction saved successfully and applied to source type ssh.*

|                   |                                                         |                                 |
|-------------------|---------------------------------------------------------|---------------------------------|
| **Field**         | **Description**                                         | **Extraction Method**           |
| time              | Event time, epoch seconds                               | Regex, highlighted sample value |
| session_id        | Unique identifier for the SSH session                   | Regex, highlighted sample value |
| src_ip            | Client IP address initiating the connection             | Regex, highlighted sample value |
| src_port          | Client-side source port                                 | Regex, highlighted sample value |
| dst_ip            | SSH server IP address                                   | Regex, highlighted sample value |
| dst_port          | Server-side destination port (22)                       | Regex, highlighted sample value |
| action            | Authentication outcome (failure, undetermined, success) | Regex, highlighted sample value |
| traffic_direction | Direction of the connection (INBOUND)                   | Regex, highlighted sample value |

### 5.4 Authentication Outcome Profiling

With action and src_ip now structured fields, a straightforward
frequency count told most of the story immediately: failures dominated
the capture, undetermined outcomes (typically connections that were
reset or dropped before authentication completed) made up about a
quarter, and genuine successes were a small minority.

![Figure 14](media/figure-14.png)

*Figure 14: Ranking source IPs by event count: 192.168.202.141 alone accounts for a third of all traffic.*

![Figure 15](media/figure-15.png)

*Figure 15: Authentication outcome breakdown: failures make up roughly 71 percent of the capture.*

|              |           |                      |
|--------------|-----------|----------------------|
| **Outcome**  | **Count** | **Share of Traffic** |
| failure      | 5,069     | ~71 percent          |
| undetermined | 1,773     | ~25 percent          |
| success      | 301       | ~4 percent           |

### 5.5 Timeline Analysis

Volume and outcome alone do not say whether an attack was sustained or a
short burst, so the failed logins were bucketed by hour to check.

![Figure 16](media/figure-16.png)

*Figure 16: Hourly timechart of failed logins: all 5,069 failures fall inside a single one-hour bucket.*

> **How this command works**
>
> ```spl
> index=* sourcetype="ssh" action="failure" | timechart span=1h count
> ```
>
> - **index=* sourcetype="ssh"** Scope the search to
>   every index, but only events tagged with the ssh source type.
> - **action="failure"** Filter down to just the
>   failed-login events, using the field built in the extraction
>   step.
> - **timechart span=1h count** Bucket the remaining
>   events into one-hour windows and count how many fall in each bucket,
>   turning a list of timestamps into a time series.

Every one of the 5,069 failed logins fell into the 2026-08-14, 17:00
bucket. There is no gradual ramp-up and no tail-off, which is far more
consistent with an automated brute-force tool firing in a tight loop
than with a person manually mistyping a password.

### 5.6 Scope and Lateral Movement Assessment

The last question was whether this was one attacker against one target,
or something broader. Counting how many distinct destinations each
source IP attempted answered that directly.

![Figure 17](media/figure-17.png)

*Figure 17: Distinct destination count per source IP: dozens of hosts each attempted logins against 17 to 48 different targets.*

> **How this command works**
>
> ```spl
> index=* sourcetype="ssh" | stats dc(dst_ip) as unique_targets count as attempts by src_ip | sort - unique_targets
> ```
>
> - **dc(dst_ip)** Distinct count. Counts each
>   destination IP once no matter how many times that source hit it, so
>   repeated attempts against the same host do not inflate the
>   number.
> - **as unique_targets** Renames that distinct-count
>   column so the output reads clearly instead of showing a generic
>   dc(dst_ip) header.
> - **count as attempts** A second aggregate in the same
>   pass: the raw event count per source, renamed to attempts, computed for
>   free alongside the distinct count.
> - **by src_ip** Groups both aggregates per source IP,
>   producing one row per attacking host.
> - **sort - unique_targets** Orders the results by the
>   renamed unique_targets column, and the leading minus sign means
>   descending, highest first.

The results split cleanly into two behaviors. 192.168.202.141, the top
talker from Section 5.4, concentrated almost all of its 2,380 attempts
against a single destination, 192.168.229.101, a classic vertical brute
force. Separately, close to fifty other source IPs each spread a much
smaller number of attempts across seventeen to forty-eight distinct
destinations, a horizontal pattern more consistent with a scan sweeping
across a subnet than a targeted attack on one host.

|                 |                    |              |                                                   |
|-----------------|--------------------|--------------|---------------------------------------------------|
| **Source IP**   | **Unique Targets** | **Attempts** | **Pattern**                                       |
| 192.168.202.141 | Low (concentrated) | 2,380        | Vertical brute force: many attempts, one target   |
| 192.168.202.68  | 48                 | 176          | Horizontal sweep: many targets, few attempts each |
| 192.168.204.45  | 48                 | 839          | Horizontal sweep with higher volume per target    |
| 192.168.202.79  | 44                 | 274          | Horizontal sweep                                  |

![Figure 18](media/figure-18.png)

*Figure 18: Source-destination pairs confirm 192.168.202.141 to 192.168.229.101 as the single largest attack relationship in the capture.*

## 6. Findings

- 71 percent of all SSH events in the capture were failed
  authentications, with genuine successes making up only about 4 percent
  of traffic.

- Every failed login in the capture occurred inside a single one-hour
  window, confirming this was a concentrated, automated event rather
  than steady background noise.

- 192.168.202.141 conducted a vertical brute force, 2,380 failed
  attempts against one destination, 192.168.229.101, alone.

- Close to fifty additional source IPs conducted a horizontal sweep,
  each attempting logins against 17 to 48 distinct destinations,
  indicating scanning across the subnet rather than a single targeted
  attack.

- 301 successful logins occurred within the same capture and should be
  cross-checked against the brute-force and sweep source lists to rule
  out a compromised credential.

### 6.1 Indicators of Compromise

Compiled in the sequence they were identified through the investigation
above:

|                            |                                                               |                                                                                                                                      |
|----------------------------|---------------------------------------------------------------|--------------------------------------------------------------------------------------------------------------------------------------|
| **Indicator**              | **Value**                                                     | **Confidence / Context**                                                                                                             |
| Primary brute-force source | 192.168.202.141                                               | High; 2,380 failed attempts against a single destination inside one hour                                                             |
| Primary brute-force target | 192.168.229.101                                               | High; sole destination for the concentrated burst                                                                                    |
| Attack window              | 2026-08-14, 17:00-18:00 (1-hour bucket)                       | High; 100 percent of failures fall in this single window                                                                             |
| Horizontal-sweep sources   | 192.168.202.68, 192.168.204.45, 192.168.202.79, and 45 others | Medium; each queried 17-48 distinct destinations, consistent with subnet-wide scanning                                               |
| Successful logins          | 301 events (~4 percent of total)                              | Medium; warrants follow-up to confirm which source/destination pairs succeeded and whether they overlap with the brute-force sources |

## 7. Security Relevance

The techniques applied here map directly onto real
authentication-focused SOC workflows:

- Action-outcome ratios (failure versus success versus undetermined) are
  the fastest first-pass signal for brute-force activity on any
  authentication log, not just SSH.

- Time-bucketing with timechart turns a volume anomaly into a shape: a
  flat baseline with one enormous spike reads very differently from
  steady elevated traffic, and points to different response actions.

- Distinct-destination counting (dc()) is the standard way to separate a
  focused attack on one system from a scan sweeping across many, using
  the same fields and almost the same query.

- Cross-referencing successful logins against known attacking source IPs
  is a direct way to check whether a brute force or sweep actually
  succeeded anywhere, which is the difference between a nuisance and an
  incident.

> **Analyst Note**
>
> 192.168.202.141 and 192.168.229.101 are the priority pair in this
> capture: a sustained, single-hour, single-target brute force is the
> clearest attack signature here. The 301 successful logins should be
> checked next, specifically whether any of them originate from
> 192.168.202.141 or any of the horizontal-sweep sources, since that would
> indicate the attack window produced a real compromise rather than just
> noise.

## 8. Conclusion

This project applied the same ingestion-to-analysis workflow used across
the series to authentication data, and the payoff was immediate: an
eight-field extraction was enough to separate a genuine brute-force
attack from routine traffic, timestamp it precisely, and distinguish two
different attacker behaviors operating in the same capture. The
distinct-count technique used to tell a vertical brute force apart from
a horizontal sweep is a reusable pattern that applies well beyond SSH,
anywhere a source is either hammering one target or probing many.

This is the fourth report in the Splunk SIEM series; the next report
applies the same workflow to tunneling log analysis.
