# Analyzing FTP Log Files Using Splunk SIEM

*File Transfer Log Analysis, Custom Field Extraction, and Anomalous Access Triage*

**Prepared By:** Awais Ahmed  
**Classification:** Educational Use  
**Series:** Splunk SIEM Log Analysis, Project 2 of 6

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
| **Report Title**   | Analyzing FTP Log Files Using Splunk SIEM               |
| **Category**       | SOC : SIEM Log Analysis                                 |
| **Tool(s) Used**   | Splunk Enterprise (Search & Reporting, Field Extractor) |
| **Data Source**    | ftp.log (raw FTP session and command events)            |
| **Classification** | Educational Use                                         |
| **Prepared By**    | Awais Ahmed                                             |

## 2. Executive Summary

This report documents the second project in a six-part Splunk SIEM SOC
series, covering FTP log analysis. A raw FTP session log was ingested
into Splunk Enterprise, structured with custom field extractions, and
then queried to profile file transfer activity across the captured
network. Unlike the DNS project that preceded it, this exercise surfaced
genuine points of interest: a heavily skewed source of traffic, a
near-equal volume of file uploads and deletions, a small number of
executable file transfers, and two explicit permission-denied events,
one of which was an anonymous attempt to retrieve a system's
.bash_history file.

FTP remains common on internal and legacy systems, and because it
transmits commands and, in the anonymous case, credentials in the clear,
its logs are a high-value source for spotting data exfiltration,
unauthorized access attempts, and anti-forensic behavior such as
deleting files immediately after uploading them.

## 3. Objective

The exercise was designed to build and demonstrate the following skills:

- Ingest a raw, file-based FTP log into Splunk and assign an appropriate
  index and source type.

- Use SPL to scope, table, and statistically summarize FTP session data.

- Build custom field extractions (timestamp, source_ip, destination_ip,
  user) through Splunk's Field Extractor.

- Profile FTP command usage (STOR, DELE, RETR, USER) to understand what
  activity is actually taking place inside each session.

- Hunt for failed or denied operations and unusual file types as
  indicators of unauthorized or suspicious activity.

## 4. Environment and Tools

|                          |                                                  |
|--------------------------|--------------------------------------------------|
| **Platform**             | Splunk Enterprise, local instance                |
| **Ingest Method**        | Add Data : Upload (file-based, ftp.log)          |
| **Source Type**          | ftp_logs (custom source type assigned at ingest) |
| **Host Field**           | Constant value, LAPTOP-QRAGDJQ9                  |
| **Index**                | Default                                          |
| **Total Events Indexed** | 5,796 FTP events                                 |

## 5. Methodology

### 5.1 Data Ingestion

The ftp.log file was onboarded through Splunk's guided Add Data
workflow. The source type was set to a custom ftp_logs type, the host
was pinned to a constant value for the capture machine, and the index
was left at its default. Splunk's source type preview confirmed FTP
session fields such as connection ID, source and destination address,
port, username, and FTP command were present in each raw event before
indexing. The upload completed successfully, indexing 5,796 FTP events.

![Figure 1](media/figure-01.png)

*Figure 1: Selecting the ftp.log source file; the previous upload is confirmed successful.*

![Figure 2](media/figure-02.png)

*Figure 2: Source type preview showing parsed FTP session events before indexing.*

![Figure 3](media/figure-03.png)

*Figure 3: Final review of ingest settings: file, source type, host, and index.*

![Figure 4](media/figure-04.png)

*Figure 4: Confirmation that the FTP log file was uploaded and indexed successfully.*

### 5.2 Initial Search and Scoping

A baseline search against the new source type confirmed all 5,796 FTP
events were indexed and searchable, each event carrying connection
metadata, a username, and an FTP command such as STOR, DELE, or PASV
response text, still unstructured at this point.

![Figure 5](media/figure-05.png)

*Figure 5: Baseline search confirming all 5,796 FTP events are indexed and searchable.*

### 5.3 Custom Field Extraction

As with the DNS project, regular expression extraction was chosen over
delimiter-based extraction since the raw FTP event is not consistently
delimited. Four fields were defined directly against a sample event:
timestamp, source_ip, destination_ip, and user, each generalized by
Splunk into a matching regex pattern and validated across the sampled
events before saving.

![Figure 6](media/figure-06.png)

*Figure 6: Choosing regular expression extraction over delimiter-based extraction for the FTP event.*

![Figure 7](media/figure-07.png)

*Figure 7: Highlighting the client address in the sample event to define the source_ip field.*

![Figure 8](media/figure-08.png)

*Figure 8: Defining the destination_ip field against the FTP server address in the sample event.*

![Figure 9](media/figure-09.png)

*Figure 9: Reviewing the saved extraction: EXTRACT_timestamp, source_ip, destination_ip, user, applied to source type ftp_logs.*

|                |                                              |                                 |
|----------------|----------------------------------------------|---------------------------------|
| **Field**      | **Description**                              | **Extraction Method**           |
| timestamp      | Event time, epoch seconds                    | Regex, highlighted sample value |
| source_ip      | Client IP address initiating the FTP session | Regex, highlighted sample value |
| destination_ip | FTP server IP address                        | Regex, highlighted sample value |
| user           | FTP username presented at login              | Regex, highlighted sample value |

### 5.4 Traffic and Command Profiling

With the new fields available, a stats query grouped events by source_ip
to identify the dominant client on the network: a single host,
192.168.202.102, accounted for 5,436 of the 5,796 events, roughly 94
percent of all FTP activity, spread across 16 distinct destination
servers. Drilling into that host's traffic showed a large volume of
passive-mode data connections consistent with automated or scripted
transfer activity rather than a single manual session.

![Figure 10](media/figure-10.png)

*Figure 10: Ranking source IPs by event count: one host accounts for roughly 94 percent of all FTP activity.*

![Figure 11](media/figure-11.png)

*Figure 11: Drilling into the dominant source IP: repeated passive-mode connections to the FTP server.*

A second query extracted the FTP command itself (USER, PASS, LIST, RETR,
STOR, DELE, QUIT) directly from the raw event text and counted
occurrences. STOR and DELE were nearly identical in volume, 1,353 and
1,351 respectively, far outweighing RETR (112) and USER (7).

![Figure 12](media/figure-12.png)

*Figure 12: FTP command frequency: uploads (STOR) and deletions (DELE) occur in near-equal volume.*

|             |                                   |                    |
|-------------|-----------------------------------|--------------------|
| **Command** | **Meaning**                       | **Observed Count** |
| STOR        | Upload a file to the server       | 1,353              |
| DELE        | Delete a file on the server       | 1,351              |
| RETR        | Download a file from the server   | 112                |
| USER        | Supply a username to authenticate | 7                  |

![Figure 13](media/figure-13.png)

*Figure 13: Reference summary of the FTP commands relevant to this analysis.*

Breaking activity out by the user field showed the traffic was
concentrated almost entirely in a single account:

|           |                         |                                                  |
|-----------|-------------------------|--------------------------------------------------|
| **User**  | **Approx. Event Count** | **Note**                                         |
| ftp       | 5,414                   | Dominant account; almost all STOR : DELE traffic |
| anonymous | 375                     | Includes the .bash_history retrieval attempt     |
| spatiald  | 7                       | Includes the denied upload attempt               |

### 5.5 Anomaly and Failure Hunting

A targeted search for the literal terms fail, failed, and denied across
all 5,796 events returned exactly two results, both permission-denied
responses from the FTP server. One was a rejected upload from an
internal host; the other was an anonymous session attempting to retrieve
a system's .bash_history file, a well-known technique for harvesting
command history and any credentials or hosts an operator may have
referenced from the shell.

![Figure 14](media/figure-14.png)

*Figure 14: The only two failed operations in the capture: a denied upload, and an anonymous attempt to retrieve .bash_history.*

|                |                    |           |             |                |                   |
|----------------|--------------------|-----------|-------------|----------------|-------------------|
| **Source IP**  | **Destination IP** | **User**  | **Command** | **Target**     | **Result**        |
| 192.168.25.254 | 192.168.202.78     | spatiald  | STOR        | /stuff         | Permission denied |
| 192.168.202.94 | 192.168.25.101     | anonymous | RETR        | /.bash_history | Permission denied |

A file-extension breakdown, extracted from filenames referenced in STOR
and RETR commands, showed the transferred files were mostly images and
text, but included five executable (.exe) transfers, a file type worth
flagging for follow-up in any FTP traffic review.

![Figure 15](media/figure-15.png)

*Figure 15: File extensions observed in transfer commands: five executable files were transferred.*

|                    |           |                                                |
|--------------------|-----------|------------------------------------------------|
| **File Extension** | **Count** | **Note**                                       |
| .exe               | 5         | Executable transfers over FTP, worth follow-up |
| .png               | 3         | Image file                                     |
| .txt               | 2         | Text file                                      |
| .jpg               | 1         | Image file                                     |

Finally, an hourly timechart run through Splunk's built-in
anomalydetection command flagged the single time bucket containing the
entire capture as statistically anomalous relative to a baseline of
near-zero FTP activity, confirming this was a concentrated burst of
activity rather than steady background traffic.

![Figure 16](media/figure-16.png)

*Figure 16: Anomaly detection against an hourly timechart flags the capture window as a statistical outlier.*

## 6. Findings

- One host (192.168.202.102) generated roughly 94 percent of all FTP
  traffic in the capture, indicating a single client or automated
  process dominated the session, not general network-wide FTP usage.

- STOR and DELE commands occurred in near-identical volume, a pattern
  consistent with files being uploaded and then deleted shortly after,
  which can be a deliberate anti-forensic step to limit what remains
  discoverable on the server.

- An anonymous session attempted to retrieve .bash_history from an FTP
  server and was denied, a clear reconnaissance or credential-harvesting
  attempt rather than routine file transfer.

- Five executable (.exe) files were transferred over FTP, an unencrypted
  protocol, which is worth flagging regardless of whether the transfers
  themselves were authorized.

- All activity clustered into a single anomalous time window rather than
  spreading evenly, consistent with a short, concentrated capture rather
  than continuous production traffic.

## 7. Security Relevance

The techniques applied here map directly onto real FTP-focused SOC
workflows:

- Top-talker analysis (stats count by source_ip) is the standard first
  pass for scoping which host is responsible for a spike in any
  protocol's traffic.

- Command-level profiling turns a generic "FTP activity" alert into a
  specific behavioral pattern, upload-heavy, delete-heavy,
  download-heavy, that can be matched against known attacker playbooks.

- Searching explicitly for failure and denial keywords is a fast,
  low-cost way to surface the handful of events, out of thousands, that
  represent an actual attempted violation rather than routine traffic.

- File-extension extraction from transfer commands supports data loss
  prevention and malware-delivery hunting on protocols that predate
  content inspection.

> **Analyst Note**
>
> The .bash_history retrieval attempt is the most significant single
> event in this capture. Whether or not it succeeded, an anonymous FTP
> session probing for a shell history file should be treated as a
> credential-harvesting indicator and correlated against authentication
> logs for the same source and destination hosts.

## 8. Conclusion

This project extended the ingestion-to-analysis workflow from the DNS
report to a second log source with meaningfully different
characteristics. Structuring the raw FTP log into source_ip,
destination_ip, user, and timestamp fields made it possible to isolate a
dominant host, profile its command behavior, and, most importantly,
surface two low-frequency but high-value security events that would have
been invisible in 5,796 lines of raw text. The near-equal STOR : DELE
ratio and the .bash_history access attempt are exactly the kind of
findings SIEM field extraction and statistical summarization are meant
to surface.

This is the second report in a six-part Splunk SIEM series; the next
report applies the same workflow to HTTP log analysis.
