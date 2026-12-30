
# 📂 Analyzing FTP Log Files Using Splunk SIEM

![SIEM](https://img.shields.io/badge/Focus-SIEM%20Analysis-blue)
![Splunk](https://img.shields.io/badge/Tool-Splunk%20Enterprise-black)
![Security](https://img.shields.io/badge/Domain-Network%20Security-red)
![Level](https://img.shields.io/badge/Level-Beginner-green)

## 📌 Introduction

File Transfer Protocol (FTP) is a network protocol used to transfer files between computers over a network. FTP activity can include user authentication, directory navigation, file uploads, file downloads, and other file-management operations.

FTP logs provide valuable information about file transfer activities, including:

- Usernames involved in FTP sessions.
- Source and destination IP addresses.
- FTP commands executed by clients.
- Files requested for download or upload.
- Authentication attempts and server responses.
- File transfer sizes and session activity.

Analyzing FTP logs using **Splunk SIEM** enables security professionals to monitor file transfer activities, investigate unusual behavior, and identify potential security incidents.

In this project, we will ingest a sample FTP log dataset into Splunk, explore its structure, create SPL searches, and investigate potentially suspicious file transfer activities.

> [!WARNING]
> Traditional FTP does not encrypt authentication credentials or file contents by default. FTP logs and packet captures may therefore contain sensitive information. Use authorized datasets, protect collected logs, and never expose real passwords in reports or screenshots.

---

## 🎯 Project Objectives

By completing this project, you will learn how to:

- Understand FTP activity and FTP log structures.
- Download and prepare a sample FTP log dataset.
- Upload FTP logs into Splunk SIEM.
- Configure indexes and sourcetypes.
- Search and inspect FTP events using SPL.
- Identify important FTP fields.
- Analyze FTP login and authentication activity.
- Monitor file upload and download operations.
- Identify frequently used FTP commands.
- Investigate failed authentication attempts.
- Detect unusual file transfer patterns.
- Prepare a basic FTP security analysis report.

---

## 🧰 Tools and Technologies

| Tool | Purpose |
|---|---|
| **Splunk Enterprise** | Log ingestion, searching, and security analysis |
| **Splunk Search & Reporting** | Running SPL queries and analyzing events |
| **SecRepo FTP Dataset** | Historical FTP sample data |
| **Web Browser** | Downloading the sample dataset |
| **VirusTotal** | Optional file hash and reputation research |

---

## 📋 Prerequisites

Before starting, ensure that you have:

- A working Splunk Enterprise instance.
- Access to the Splunk Web interface.
- Basic knowledge of navigating Splunk.
- A sample FTP log file downloaded to your computer.
- Basic understanding of FTP commands and file transfers.

### Sample FTP Dataset

For this exercise, use the FTP log dataset provided by SecRepo.

🔗 **Download FTP Dataset:** https://www.secrepo.com/maccdc2012/ftp.log.gz

The dataset is part of the historical MACCDC2012 network traffic collection.

> [!NOTE]
> This is historical sample data. It does not represent live FTP activity from your network. The actual log fields and event structure must be inspected before configuring Splunk field extraction.

---

## 🔄 Project Workflow

```mermaid
flowchart TD
    A["Download Sample FTP Logs"] --> B["Extract and Inspect Log File"]
    B --> C["Open Splunk Web"]
    C --> D["Upload FTP Dataset"]
    D --> E["Configure Index and Sourcetype"]
    E --> F["Verify Indexed Events"]
    F --> G["Inspect FTP Log Fields"]
    G --> H["Extract Relevant Fields"]
    H --> I["Analyze FTP Commands"]
    I --> J["Investigate Login Activity"]
    J --> K["Analyze File Transfers"]
    K --> L["Identify Unusual Activity"]
    L --> M["Prepare Security Report"]
```

---

# 🛠️ Practical Implementation

## Step 1: Download the Sample FTP Log File

Download the sample FTP log file from SecRepo:

🔗 https://www.secrepo.com/maccdc2012/ftp.log.gz

Save the downloaded file to a location accessible from your computer.

The downloaded file uses GZIP compression.

If necessary, extract it using an archive utility such as 7-Zip or an appropriate GZIP utility.

After extraction, open the resulting file using a text editor.

### Understand the FTP Log Structure

Depending on the dataset format, FTP logs may contain fields such as:

| Field | Description |
|---|---|
| Timestamp | Time when the FTP event occurred |
| Source IP | IP address of the FTP client |
| Source Port | Client-side port |
| Destination IP | IP address of the FTP server |
| Destination Port | Server-side port |
| Username | FTP account involved in the session |
| Command | FTP command executed |
| Argument | Command argument, such as a filename |
| Response Code | FTP server response code |
| Response Message | Text returned by the FTP server |
| File Size | Size of a transferred file, if recorded |
| Transfer Status | Available information about transfer completion |

### Common FTP Commands

| Command | Description |
|---|---|
| USER | Specifies the username |
| PASS | Submits the password |
| LIST | Lists directory contents |
| PWD | Displays the current working directory |
| CWD | Changes the working directory |
| RETR | Requests a file download |
| STOR | Requests a file upload |
| DELE | Deletes a file |
| MKD | Creates a directory |
| RMD | Removes a directory |
| QUIT | Ends the FTP session |

> [!IMPORTANT]
> FTP commands and server responses are different types of events. A command such as `RETR` or `STOR` indicates a requested operation; it does not independently prove that the transfer completed successfully.

---

## Step 2: Upload FTP Logs to Splunk

1. Open your Splunk Web interface.
2. Log in using your Splunk credentials.
3. Navigate to **Add Data**.
4. Select **Upload**.
5. Click **Select File**.
6. Browse to the extracted FTP log file.
7. Select the file and proceed.

Splunk provides an upload workflow that allows users to ingest local log files.

---

## Step 3: Configure the Source Type and Index

After selecting the file, review the data preview and input settings.

For this exercise, use the following example configuration:

| Setting | Example | Description |
|---|---|---|
| Host | `ftp-lab` | Identifies the logical source host |
| Source Type | `maccdc_ftp` | Custom label for this FTP dataset |
| Index | `ftp_lab` | Dedicated index for FTP analysis |

These are example names. Use the same values consistently in your SPL searches.

### Review the Log Format

Before submitting the file, check:

- Are events separated by individual lines?
- Does the file contain a `#fields` header?
- Are fields separated by tabs?
- Are timestamps recognized correctly?
- Are filenames and command arguments preserved?
- Are multiple FTP records being combined into one event?

The SecRepo dataset may use a Zeek/Bro-style tab-separated log format. If so, inspect its `#fields` header and configure field extraction according to the actual field order and delimiters.

Do not assume that a generic `ftp` sourcetype will automatically extract every field.

After reviewing the settings:

1. Confirm the event-breaking configuration.
2. Verify timestamp recognition.
3. Select the intended index.
4. Review the source type.
5. Click **Submit**.

---

## Step 4: Verify the FTP Log Upload

After uploading the dataset, navigate to **Search & Reporting**.

Run the following search:

```spl
index=ftp_lab sourcetype=maccdc_ftp
```

To display the first 20 events:

```spl
index=ftp_lab sourcetype=maccdc_ftp
| head 20
```

To calculate the total number of indexed FTP events:

```spl
index=ftp_lab sourcetype=maccdc_ftp
| stats count AS total_ftp_events
```

### What to verify

- Events are successfully indexed.
- Individual FTP records are displayed correctly.
- Timestamps are recognized.
- The raw event data is readable.
- The selected index and sourcetype are correct.

> [!WARNING]
> If no events appear, verify the selected time range, index, sourcetype, and upload status. Incorrect event-breaking or timestamp settings can also affect search results.

---

# 🔍 FTP Log Analysis Using SPL

The following searches assume that the relevant FTP fields have been extracted.

The sample searches use common Zeek/Bro-style field names:

| Field | Meaning |
|---|---|
| `id.orig_h` | FTP client IP address |
| `id.resp_h` | FTP server IP address |
| `user` | FTP username |
| `command` | FTP command |
| `arg` | Command argument |
| `reply_code` | FTP server response code |
| `reply_msg` | FTP server response message |
| `file_size` | Recorded file size, where available |
| `ts` | Event timestamp, where available |

Your dataset may use different field names. Confirm the actual fields before running the searches.

## Step 5: Inspect Available FTP Fields

Start by examining a sample of indexed events.

```spl
index=ftp_lab sourcetype=maccdc_ftp
| head 20
```

Review the extracted fields and raw event content.

To identify available fields:

```spl
index=ftp_lab sourcetype=maccdc_ftp
| fieldsummary
```

If the fields are not extracted automatically, configure field extraction based on the actual log structure.

### Example: Extract Fields Using rex

The following example illustrates how to extract a username from a raw event containing a `user=` value:

```spl
index=ftp_lab sourcetype=maccdc_ftp
| rex field=_raw "user=(?<ftp_username>[^\t ]+)"
| table _time ftp_username _raw
```

This is only an example. The expression must match the actual structure of your log records.

For tab-separated Zeek/Bro logs, delimiter-based extraction using the header and field order is generally more reliable than applying an unrelated regular expression.

---

## Step 6: Search for FTP Events

Retrieve all events from the uploaded FTP dataset.

```spl
index=ftp_lab sourcetype=maccdc_ftp
```

To display selected fields:

```spl
index=ftp_lab sourcetype=maccdc_ftp
| table _time id.orig_h id.resp_h user command arg reply_code
```

### What to investigate

- Which devices are communicating with FTP servers?
- Which FTP usernames are being used?
- What commands are being executed?
- Which files are being accessed?
- Are there repeated authentication failures?
- Are there unexpected FTP servers or clients?

---

## Step 7: Identify the Most Active FTP Clients

Determine which client IP addresses generate the highest number of FTP events.

```spl
index=ftp_lab sourcetype=maccdc_ftp
| stats count AS total_events BY id.orig_h
| sort - total_events
| head 20
```

### Security relevance

Investigate:

- Clients generating unusually high FTP activity.
- Unknown devices communicating with FTP servers.
- Devices accessing FTP services outside expected operating periods.
- Clients repeatedly attempting authentication.

A high event count alone does not indicate malicious activity. Compare the results with normal network behavior.

---

## Step 8: Identify Frequently Used FTP Commands

Analyze the most frequently observed FTP commands.

```spl
index=ftp_lab sourcetype=maccdc_ftp
| stats count AS command_count BY command
| sort - command_count
```

### Security relevance

Look for:

- Unusual use of file deletion commands.
- Unexpected directory creation or removal.
- Repeated file download requests.
- Repeated file upload requests.
- Unusual command sequences.

For example, repeated `DELE` operations may deserve investigation if they are unexpected for the account or server.

---

## Step 9: Monitor FTP File Downloads

The FTP `RETR` command requests a file download from the FTP server.

Search for download requests:

```spl
index=ftp_lab sourcetype=maccdc_ftp command=RETR
| table _time id.orig_h id.resp_h user command arg reply_code reply_msg
```

Count download requests by user:

```spl
index=ftp_lab sourcetype=maccdc_ftp command=RETR
| stats count AS download_requests BY user
| sort - download_requests
```

### Security relevance

Investigate:

- Accounts downloading unusually large numbers of files.
- Unexpected downloads from sensitive directories.
- Downloads performed by unfamiliar users.
- Repeated download requests for the same file.

> [!NOTE]
> A `RETR` event indicates a download request. To establish whether the transfer completed, correlate it with server responses and any available transfer-status or file-transfer records.

---

## Step 10: Monitor FTP File Uploads

The FTP `STOR` command requests that a file be stored on the FTP server.

Search for upload requests:

```spl
index=ftp_lab sourcetype=maccdc_ftp command=STOR
| table _time id.orig_h id.resp_h user command arg reply_code reply_msg
```

Count upload requests by user:

```spl
index=ftp_lab sourcetype=maccdc_ftp command=STOR
| stats count AS upload_requests BY user
| sort - upload_requests
```

### Security relevance

Investigate:

- Unexpected uploads to FTP servers.
- Upload activity from unauthorized accounts.
- Unusual file names or extensions.
- Upload requests outside normal operating hours.
- Repeated uploads to unfamiliar destinations.

---

## Step 11: Investigate FTP Authentication Activity

FTP authentication commonly involves the `USER` and `PASS` commands.

Search for username-related activity:

```spl
index=ftp_lab sourcetype=maccdc_ftp command=USER
| table _time id.orig_h id.resp_h user arg reply_code reply_msg
```

Search for password-related command events without displaying any raw credentials:

```spl
index=ftp_lab sourcetype=maccdc_ftp command=PASS
| stats count AS password_command_events BY id.orig_h id.resp_h
| sort - password_command_events
```

> [!WARNING]
> Never display, export, or include actual FTP passwords in screenshots, reports, or public repositories. Authentication command events can contain sensitive information in some log formats.

### Investigate Failed Login Attempts

FTP response codes can help identify unsuccessful authentication attempts.

A common FTP response for an unsuccessful login is `530`, although the exact response text and behavior can vary.

```spl
index=ftp_lab sourcetype=maccdc_ftp reply_code=530
| stats count AS failed_attempts BY id.orig_h user
| sort - failed_attempts
```

### Security relevance

Look for:

- Repeated failed login attempts.
- Multiple usernames attempted from one client.
- Failed authentication followed by successful login activity.
- Unexpected login attempts from unfamiliar IP addresses.

These patterns may indicate password guessing, misconfigured applications, or legitimate user errors. Additional investigation is required.

---

## Step 12: Analyze FTP Server Responses

FTP response codes provide information about how the server handled client requests.

Analyze the response codes:

```spl
index=ftp_lab sourcetype=maccdc_ftp
| stats count AS response_count BY reply_code
| sort - response_count
```

### Common FTP Response Codes

| Response Code | Meaning |
|---|---|
| 200 | Command successful |
| 220 | Service ready |
| 221 | Service closing control connection |
| 226 | Closing data connection; requested file action successful |
| 230 | User logged in |
| 250 | Requested file action completed |
| 331 | Username accepted; password required |
| 425 | Cannot open data connection |
| 530 | Not logged in |
| 550 | Requested action not taken; file unavailable or access denied |

### Security relevance

Investigate repeated:

- `530` responses indicating failed login attempts.
- `550` responses indicating failed file access or permission issues.
- `425` responses indicating data connection problems.

Not every error response is malicious. Check the account, client, requested operation, and surrounding events.

---

## Step 13: Analyze File Transfer Activity by User

Identify which FTP accounts generate the most upload and download requests.

```spl
index=ftp_lab sourcetype=maccdc_ftp
(command=RETR OR command=STOR)
| stats count AS transfer_requests BY user command
| sort - transfer_requests
```

### Security relevance

Look for:

- Accounts generating unusually high transfer activity.
- Unexpected file uploads by ordinary users.
- Downloads from privileged accounts.
- Accounts performing operations inconsistent with their normal responsibilities.

---

## Step 14: Analyze Recorded File Sizes

If the FTP dataset contains a numeric `file_size` field, analyze the recorded transfer sizes.

```spl
index=ftp_lab sourcetype=maccdc_ftp
| eval transfer_size=tonumber(file_size)
| where isnotnull(transfer_size)
| stats count AS recorded_transfers sum(transfer_size) AS total_bytes avg(transfer_size) AS average_bytes BY user
| sort - total_bytes
```

### What this search does

- `tonumber()` converts the field into a numeric value.
- `where` excludes records without a valid numeric size.
- `count` counts matching records.
- `sum` calculates the total recorded bytes.
- `avg` calculates the average recorded size.

> [!NOTE]
> A dataset may record file sizes only for certain events or may not contain this field at all. Confirm the field's meaning before interpreting these values as completed transfer volumes.

---

## Step 15: Identify Unusual FTP Activity Over Time

Analyze FTP event volume in five-minute intervals.

```spl
index=ftp_lab sourcetype=maccdc_ftp
| timechart span=5m count AS ftp_events
```

### What to investigate

- Sudden increases in FTP activity.
- Repeated login attempts within short periods.
- Unusual bursts of upload or download requests.
- Activity outside expected business hours.

For more focused analysis, monitor upload requests over time:

```spl
index=ftp_lab sourcetype=maccdc_ftp command=STOR
| timechart span=5m count AS upload_requests
```

---

## Step 16: Investigate Unusual File Extensions

Analyze filenames or command arguments for common file extensions.

```spl
index=ftp_lab sourcetype=maccdc_ftp
| eval file_extension=lower(replace(arg, "^.*\\.", ""))
| stats count AS file_events BY file_extension
| sort - file_events
```

Potentially interesting extensions may include:

| Extension | Typical File Type |
|---|---|
| `.exe` | Windows executable |
| `.dll` | Windows dynamic-link library |
| `.zip` | Compressed archive |
| `.7z` | Compressed archive |
| `.pdf` | PDF document |
| `.docx` | Word document |
| `.ps1` | PowerShell script |
| `.sh` | Shell script |

> [!IMPORTANT]
> File extensions are not proof of file content or maliciousness. The `arg` field may also contain directory names, command parameters, or values that are not filenames. Validate the extracted filename before interpreting the results.

---

# 📊 Additional FTP Investigation Queries

The following searches provide additional SPL practice.

## 1. Find the Top FTP Users

```spl
index=ftp_lab sourcetype=maccdc_ftp
| stats count AS total_events BY user
| sort - total_events
| head 20
```

## 2. Find the Top FTP Servers

```spl
index=ftp_lab sourcetype=maccdc_ftp
| stats count AS total_events BY id.resp_h
| sort - total_events
| head 20
```

## 3. Identify Users Performing Multiple Uploads

```spl
index=ftp_lab sourcetype=maccdc_ftp command=STOR
| stats count AS upload_requests BY user
| where upload_requests > 5
| sort - upload_requests
```

## 4. Identify Repeated Failed Login Attempts

```spl
index=ftp_lab sourcetype=maccdc_ftp reply_code=530
| stats count AS failed_attempts dc(user) AS usernames_attempted BY id.orig_h
| where failed_attempts > 5
| sort - failed_attempts
```

## 5. Find File Deletion Requests

```spl
index=ftp_lab sourcetype=maccdc_ftp command=DELE
| table _time id.orig_h id.resp_h user arg reply_code reply_msg
```

## 6. Find Directory Removal Requests

```spl
index=ftp_lab sourcetype=maccdc_ftp command=RMD
| table _time id.orig_h id.resp_h user arg reply_code reply_msg
```

## 7. Review FTP Activity for a Specific Client

Replace the example IP address with an address observed in your dataset.

```spl
index=ftp_lab sourcetype=maccdc_ftp id.orig_h="192.168.1.10"
| table _time id.orig_h id.resp_h user command arg reply_code
```

> [!NOTE]
> The thresholds used in these examples are for practice. Production detections should be based on an understanding of normal FTP activity, business requirements, and historical baselines.

---

# 🧪 Practical Exercises

Complete the following exercises to reinforce your understanding.

| Exercise | Task | Expected Learning Outcome |
|---|---|---|
| 1 | Download and upload the FTP dataset | Understand log ingestion |
| 2 | Verify indexed events | Confirm data availability |
| 3 | Inspect available FTP fields | Understand log structure |
| 4 | Identify active FTP clients | Analyze client activity |
| 5 | Identify frequently used commands | Understand FTP operations |
| 6 | Analyze download requests | Monitor file retrieval |
| 7 | Analyze upload requests | Monitor file submissions |
| 8 | Investigate failed logins | Identify authentication anomalies |
| 9 | Analyze FTP response codes | Understand server responses |
| 10 | Investigate file sizes | Analyze recorded transfer volume |
| 11 | Identify unusual file extensions | Investigate potentially risky file activity |
| 12 | Analyze FTP activity over time | Identify unusual traffic patterns |
| 13 | Prepare an FTP security report | Document investigation findings |

---

# 📝 FTP Security Analysis Report Template

After completing the exercises, document your observations.

## 1. Project Information

| Item | Details |
|---|---|
| Project | FTP Log Analysis Using Splunk SIEM |
| Dataset | MACCDC2012 FTP Logs |
| SIEM Platform | Splunk Enterprise |
| Analysis Type | FTP Activity and Security Analysis |
| Analyst | [Your Name] |
| Analysis Date | [Date] |

## 2. Analysis Summary

Describe the FTP dataset, the analysis performed, and the overall observations.

## 3. Key Findings

| Investigation Area | Observation | Status |
|---|---|---|
| FTP Clients | [Document observations] | [Normal / Investigate] |
| FTP Users | [Document observations] | [Normal / Investigate] |
| FTP Commands | [Document observations] | [Normal / Investigate] |
| File Uploads | [Document observations] | [Normal / Investigate] |
| File Downloads | [Document observations] | [Normal / Investigate] |
| Failed Logins | [Document observations] | [Normal / Investigate] |
| File Transfer Sizes | [Document observations] | [Normal / Investigate] |
| Unusual File Activity | [Document observations] | [Unverified / Investigate] |

## 4. Evidence Collection

Include relevant evidence such as:

- Splunk search queries.
- Screenshots of FTP event searches.
- Top FTP clients and users.
- FTP command statistics.
- Failed login results.
- Upload and download activity.
- File transfer size statistics.
- Relevant server response codes.

## 5. Conclusion

Summarize the findings and identify any FTP activity that requires further investigation.

Clearly distinguish between:

- Normal FTP activity.
- Unusual but unconfirmed activity.
- Confirmed security incidents, if supported by sufficient evidence.

---

# 🔐 Security Best Practices

When monitoring FTP activity:

- Avoid using traditional FTP for sensitive file transfers.
- Prefer secure alternatives such as SFTP or FTPS.
- Restrict FTP access to authorized users and systems.
- Use strong authentication and appropriate account permissions.
- Monitor repeated failed authentication attempts.
- Monitor unexpected file uploads and downloads.
- Review access to sensitive directories.
- Protect FTP logs from unauthorized access or modification.
- Restrict access to Splunk indexes containing sensitive information.
- Avoid storing plaintext passwords in searchable logs.
- Correlate FTP activity with endpoint, firewall, and authentication logs.
- Retain relevant logs according to organizational security policies.

---

# ⚠️ Common Challenges and Troubleshooting

| Problem | Possible Cause | Suggested Action |
|---|---|---|
| No FTP events returned | Incorrect index or sourcetype | Verify upload settings |
| Events appear as one record | Incorrect event-breaking configuration | Review line-breaking settings |
| Missing FTP fields | Field extraction not configured | Inspect raw events and configure extraction |
| Incorrect timestamps | Timestamp parsing issue | Review timestamp recognition |
| Username field is empty | Field name or extraction issue | Inspect the actual log format |
| File size calculations fail | Field contains non-numeric values | Convert and validate values using `tonumber()` |
| No failed login events | Dataset contains no matching failures | Review raw records and available response codes |
| Upload/download searches return no results | Command field is missing or named differently | Inspect extracted command values |

---

# 📚 Key Concepts Learned

After completing this project, you should understand:

- The purpose of FTP logs in network security monitoring.
- How to ingest FTP logs into Splunk SIEM.
- The importance of indexes and sourcetypes.
- How to inspect raw FTP events and extracted fields.
- How to use SPL commands such as `stats`, `sort`, `rex`, `eval`, and `timechart`.
- How to monitor FTP login activity.
- How to identify upload and download requests.
- How to analyze FTP commands and server response codes.
- How to investigate unusual file transfer behavior.
- How to document FTP security findings.

---

# 🔗 Official Documentation and References

| Resource | Description |
|---|---|
| [Splunk Documentation](https://help.splunk.com/) | Official Splunk product documentation |
| [Splunk Upload Data](https://help.splunk.com/en/splunk-enterprise/get-data-in/get-started-with-getting-data-in/10.0/how-to-get-data-into-your-splunk-deployment/upload-data) | Uploading files into Splunk |
| [Splunk rex Command](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.2/search-commands/rex) | Extracting fields using regular expressions |
| [Splunk stats Command](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.2/search-commands/stats) | Aggregating search results |
| [Splunk timechart Command](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.2/search-commands/timechart) | Analyzing activity over time |
| [SecRepo](https://www.secrepo.com/) | Security data sample repository |
| [Zeek Documentation](https://docs.zeek.org/) | Understanding Zeek network protocol logs |
| [VirusTotal](https://www.virustotal.com/) | File and domain reputation research |

---

## 🏁 Conclusion

FTP log analysis is an important part of network security monitoring because it provides visibility into file transfer operations, user authentication, and interactions between clients and FTP servers.

Using Splunk SIEM, security analysts can transform raw FTP logs into searchable events, identify unusual activity, investigate failed authentication attempts, and monitor file upload and download requests.

This project provides practical experience with log ingestion, field extraction, SPL searches, FTP activity monitoring, anomaly investigation, and security reporting.

**Keep practicing, investigate carefully, and always validate your findings with supporting evidence.** 🔐
