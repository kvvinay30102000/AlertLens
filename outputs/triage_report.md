# AlertLens triage report

> ⚠️ **AI-assisted triage. Analyst review required.**

- Generated: 2026-12-21 17:37 UTC
- Model: `claude-haiku-5-5`
- Alerts triaged: 15 of 15 (0 failed)
- Tokens: 41,976 in / 7,095 out | estimated cost: $0.0077

## Severity overview

🔴 Critical: **5** | 🟠 High: **5** | 🟡 Medium: **1** | 🟢 Low: **4**

## Queue (work top to bottom)

| alert_id   | severity   | verdict             | mitre_technique_id   | activity_type                                              | escalate_to_l2   | confidence   |
|:-----------|:-----------|:--------------------|:---------------------|:-----------------------------------------------------------|:-----------------|:-------------|
| A003       | 🔴 Critical | true_positive       | T1110.001            | Brute force with successful logon and privilege escalation | ⬆️ Yes           | High         |
| A004       | 🔴 Critical | true_positive       | T1059.001            | Malicious document execution (macro-based initial access)  | ⬆️ Yes           | High         |
| A005       | 🔴 Critical | needs_investigation | T1136.001            | Unauthorised privileged account creation                   | ⬆️ Yes           | Medium       |
| A010       | 🔴 Critical | true_positive       | T1071                | Command and control                                        | ⬆️ Yes           | High         |
| A011       | 🔴 Critical | true_positive       | T1003.001            | Credential dumping                                         | ⬆️ Yes           | High         |
| A001       | 🟠 High     | true_positive       | T1110.001            | Brute force                                                | ⬆️ Yes           | High         |
| A002       | 🟠 High     | true_positive       | T1110.003            | Password spraying                                          | ⬆️ Yes           | High         |
| A007       | 🟠 High     | true_positive       | T1566.002            | Phishing                                                   | ⬆️ Yes           | High         |
| A009       | 🟠 High     | needs_investigation | T1550.004            | Account compromise (suspected)                             | ⬆️ Yes           | Medium       |
| A012       | 🟠 High     | needs_investigation | T1053.005            | Persistence                                                | ⬆️ Yes           | Medium       |
| A006       | 🟡 Medium   | true_positive       | T1566.001            | Malware                                                    | No               | High         |
| A008       | 🟢 Low      | true_positive       | T1595.001            | Reconnaissance                                             | No               | High         |
| A013       | 🟢 Low      | false_positive      | N/A                  | Authorised activity                                        | No               | High         |
| A014       | 🟢 Low      | false_positive      | N/A                  | Authentication error                                       | No               | High         |
| A015       | 🟢 Low      | false_positive      | N/A                  | Authorised activity                                        | No               | Medium       |

## Details

### A003: 🔴 Critical · Brute force with successful logon and privilege escalation

**Summary:** The account a.khan had 37 failed logon attempts from 198.51.100.23 within six minutes, then logged on successfully over RDP (LogonType 10) from an unknown workstation. The logon was followed immediately by special privileges being assigned (SeDebugPrivilege and SeBackupPrivilege), which are commonly used for credential dumping and system-wide access. This pattern indicates a brute-force attack that succeeded and was followed by privileged activity.

**Why this severity:** A successful logon after brute force, followed by assignment of SeDebugPrivilege and SeBackupPrivilege, is a confirmed compromise pattern under the Critical rules.

**MITRE ATT&CK:** T1110.001 Brute Force: Password Guessing · **Verdict:** true_positive · **Confidence:** High

**Next steps:**
1. Disable or reset the password for a.khan and terminate any active sessions for this account on SRV-APP-02
1. Block 198.51.100.23 at the perimeter and check other hosts for logons from this IP
1. Review what the session did on SRV-APP-02 after 22:08:19Z, including process creation, LSASS access, and any dump or archive files created
1. Check whether a.khan's account or credentials were used on other systems, and confirm whether the user made this logon
1. Preserve logs and the host state for forensic review before any remediation

### A004: 🔴 Critical · Malicious document execution (macro-based initial access)

**Summary:** Word (WINWORD.EXE) opened a macro-enabled document, Invoice_Dec2026.docm, from l.meyer's Downloads folder on WS-HR-007, and that document launched a hidden, encoded PowerShell command. The decoded command downloads a script named update.ps1 from 203.0.113.77, which is a typical malicious document delivery chain. The log does not show whether the download succeeded or whether the script ran.

**Why this severity:** An Office macro spawned a hidden, encoded PowerShell download, which is strong evidence of malicious code execution on the host.

**MITRE ATT&CK:** T1059.001 Command and Scripting Interpreter: PowerShell · **Verdict:** true_positive · **Confidence:** High

**Next steps:**
1. Isolate WS-HR-007 from the network now, then confirm with the L2 team before any further change
1. Check for child processes of powershell.exe on WS-HR-007 and for any file written from the download of update.ps1
1. Search the environment for connections to 203.0.113.77 and for other copies of Invoice_Dec2026.docm
1. Get the hash of Invoice_Dec2026.docm and update.ps1 and check them against threat intelligence
1. Contact l.meyer to confirm whether they expected the invoice and whether they enabled macros

### A005: 🔴 Critical · Unauthorised privileged account creation

**Summary:** The account t.nguyen created a new account, svc_backup2, on SRV-FILE-01 and then added it to the local Administrators group within seconds. The request came from WS-DEV-022 (10.0.4.88), and the log has no change ticket to show the change was approved. Unapproved creation of an admin account is a common step in persistence and privilege escalation.

**Why this severity:** A new account was created and given administrator rights without a change ticket, which matches the Critical criteria for unauthorised admin account creation.

**MITRE ATT&CK:** T1136.001 Create Account: Local Account · **Verdict:** needs_investigation · **Confidence:** Medium

**Next steps:**
1. Immediately confirm with t.nguyen whether they created svc_backup2 and why
1. Disable svc_backup2 and remove it from Administrators while the investigation runs, if the owner cannot confirm it
1. Check WS-DEV-022 for signs of compromise, such as unusual logons, processes or remote sessions around 02:14Z
1. Review t.nguyen's recent logon activity and any other account changes on SRV-FILE-01
1. Check whether svc_backup2 has logged on anywhere or been used by a service

### A010: 🔴 Critical · Command and control

**Summary:** A process named svc host (svchost.exe) running from the user's AppData\Roaming folder on WS-ENG-019 made 120 outbound TCP connections to 198.51.100.200 on port 4444 over two hours, at a steady 60-second interval. A genuine Windows svchost.exe runs from System32, not from a user profile, and port 4444 is commonly used by remote-access and backdoor tools. The regular beaconing pattern strongly suggests command-and-control activity.

**Why this severity:** A masquerading process from a user profile is beaconing on a regular schedule to a rare external host, which is a likely active compromise.

**MITRE ATT&CK:** T1071 Application Layer Protocol · **Verdict:** true_positive · **Confidence:** High

**Next steps:**
1. Isolate WS-ENG-019 from the network, or block 198.51.100.200 at the perimeter, following your containment procedure
1. Collect the hash and full path of C:\Users\p.kowalski\AppData\Roaming\svchost.exe and check it against threat intelligence
1. Search the environment for other hosts connecting to 198.51.100.200 or using port 4444
1. Review Sysmon EventID 1 on WS-ENG-019 to identify the parent process and how svchost.exe was started
1. Confirm with p.kowalski whether they recognise the program, and check their account for signs of compromise

### A011: 🔴 Critical · Credential dumping

**Summary:** On SRV-APP-02, user a.khan ran rundll32 with comsvcs.dll MiniDump against the LSASS process (PID 692) and wrote a full memory dump to C:\Windows\Temp\ls.dmp. The process was opened with full access rights (0x1FFFFF). This is a common method for dumping credentials from memory, and it is very unlikely to be routine administration.

**Why this severity:** The log shows a successful LSASS memory dump with full access, which is a credential dumping action that is very likely malicious.

**MITRE ATT&CK:** T1003.001 OS Credential Dumping: LSASS Memory · **Verdict:** true_positive · **Confidence:** High

**Next steps:**
1. Immediately isolate SRV-APP-02 from the network, after checking with L2 and the server owner that this will not disrupt a critical service
1. Confirm whether ls.dmp exists at C:\Windows\Temp\ls.dmp and preserve it as evidence without opening it
1. Disable or reset the a.khan account and review its recent logons and activity across the environment
1. Search other hosts for similar comsvcs.dll MiniDump command lines and for any use of ls.dmp
1. Ask a.khan whether they ran this command and check for any change record that would explain it

### A001: 🟠 High · Brute force

**Summary:** The account j.miller had 58 failed network logons to WS-FIN-014 in about 4 minutes, all from external IP 203.0.113.45 over NTLM. The high rate and the external source point to automated password guessing. The log does not show a successful logon, so compromise is not confirmed.

**Why this severity:** Dozens of rapid failed logons from an external address is a strong sign of an attack in progress, but the log shows no successful logon yet.

**MITRE ATT&CK:** T1110.001 Brute Force: Password Guessing · **Verdict:** true_positive · **Confidence:** High

**Next steps:**
1. Search for 4624 logons for j.miller from 203.0.113.45 or any external IP, before and after this window
1. Check whether WS-FIN-014 is reachable from the internet and whether the source IP is blocked at the perimeter
1. Check for other failed logons for j.miller or other accounts from 203.0.113.45
1. Confirm with j.miller whether they were trying to log on from outside the network, and ask them to reset the password if not
1. Block 203.0.113.45 at the firewall if it is not already blocked

### A002: 🟠 High · Password spraying

**Summary:** A single external IP address, 198.51.100.17, made 42 failed network logons against DC-01 in about 2.5 minutes, targeting 41 different usernames over NTLM. The spread across many accounts with one failure each is the pattern of password spraying, which tries a few common passwords against many users to avoid lockouts. Because no logon succeeded in the log, compromise is not confirmed.

**Why this severity:** This is an active password spraying attack against the domain controller, and the log does not show whether any account was compromised.

**MITRE ATT&CK:** T1110.003 Brute Force: Password Spraying · **Verdict:** true_positive · **Confidence:** High

**Next steps:**
1. Block 198.51.100.17 at the perimeter firewall and check for other sources hitting DC-01 or other domain controllers
1. Search for EventID 4624 (type 3, NTLM) from 198.51.100.17 and for any success right after the failures, for all 41 targeted accounts
1. Check the 41 targeted accounts for lockouts, and force a password reset on any account with a successful logon
1. Review whether the NTLM and external exposure of DC-01 can be restricted

### A007: 🟠 High · Phishing

**Summary:** s.patel clicked a link in an email from a lookalike domain (micros0ft-helpdesk.example.net) that claims their password expires today. The link points to a fake login page for a Microsoft-style sign-in, and the email failed SPF and has no DKIM signature. The log does not show whether any credentials were entered on the page.

**Why this severity:** A phishing link was clicked and the page was allowed, so credential theft is possible but not yet confirmed.

**MITRE ATT&CK:** T1566.002 Phishing: Spearphishing Link · **Verdict:** true_positive · **Confidence:** High

**Next steps:**
1. Contact s.patel to find out whether they entered a password or MFA code on the page
1. If credentials were entered, reset the password, revoke active sessions and tokens, and review recent sign-in logs for s.patel
1. Block the sender domain and the login URL at the email gateway and web proxy
1. Search the mail system for other messages from the same sender or with the same subject and check whether other users received them

### A009: 🟠 High · Account compromise (suspected)

**Summary:** k.hoffmann signed in successfully from Erlangen, Germany at 07:58:12Z, then again 24 minutes later from Singapore at 08:22:51Z, using a different IP address and an unknown device. The second sign-in shows MFA as satisfied through a token, and the log gives no device ID, so it is unclear whether the user or someone holding a stolen session token made it.

**Why this severity:** A physically impossible sign-in with a reused MFA token and an unknown device suggests stolen credentials or session material, but the user could still be travelling or using a VPN.

**MITRE ATT&CK:** T1550.004 Use Alternate Authentication Material: Web Session Cookie · **Verdict:** needs_investigation · **Confidence:** Medium

**Next steps:**
1. Contact k.hoffmann through a known channel to confirm whether they are in Singapore or using a VPN
1. Pull the full sign-in logs for k.hoffmann and check for other foreign or unusual locations, user agents, or failed MFA prompts
1. Revoke active sessions and refresh tokens for k.hoffmann if the user cannot confirm the Singapore sign-in
1. Check mailbox audit logs for inbox rules, forwarding, or mail sent from the Singapore session

### A012: 🟠 High · Persistence

**Summary:** User r.costa created a scheduled task named UpdateCheck on WS-MKT-004 that runs C:\Users\Public\upd.exe at every logon with the highest available privileges. The task name imitates a legitimate Windows update task, and the executable sits in a world-writable public folder, which is a common persistence pattern. The log does not show whether upd.exe is a known application or whether r.costa created the task on purpose.

**Why this severity:** A logon-triggered, highest-privilege task running an executable from a public folder with a disguised name is a strong sign of persistence, though it has not been confirmed as malicious.

**MITRE ATT&CK:** T1053.005 Scheduled Task/Job: Scheduled Task · **Verdict:** needs_investigation · **Confidence:** Medium

**Next steps:**
1. Retrieve upd.exe from C:\Users\Public and check its hash, signature and reputation
1. Check the process tree for upd.exe on WS-MKT-004 to see whether it has already run
1. Ask r.costa whether they created the UpdateCheck task and why
1. Search other hosts for scheduled tasks with the same name or the same executable path

### A006: 🟡 Medium · Malware

**Summary:** Microsoft Defender for Endpoint detected the Emotet trojan in Order_Details.exe, which was extracted from a zip file in m.rossi's Downloads folder on WS-SALES-031. The file was quarantined and marked remediated before it ran. The log does not show how the zip reached the user's Downloads folder.

**Why this severity:** Known malware was blocked and quarantined before execution, but the delivery path still needs to be checked for follow-up.

**MITRE ATT&CK:** T1566.001 Phishing: Spearphishing Attachment · **Verdict:** true_positive · **Confidence:** High

**Next steps:**
1. Check m.rossi's mailbox for the email that delivered Order_Details.zip and identify the sender
1. Confirm the quarantine succeeded and that no Order_Details.exe process ran on WS-SALES-031
1. Search for the SHA256 hash across other endpoints and the mail gateway
1. Ask m.rossi whether they opened the file or entered any credentials

### A008: 🟢 Low · Reconnaissance

**Summary:** The external address 203.0.113.99 sent TCP probes to 1024 ports (1-1024) on 10.0.5.20 within 40 seconds. The firewall denied all of them, and the sampled ports include common targets such as SSH, RDP, SMB and HTTP/HTTPS. This is a port scan that was blocked at the perimeter, and the log does not show any open port or response from the target.

**Why this severity:** The scan was denied by the firewall and no successful connection is shown, so it is blocked noise, though the target was probed across its full port range.

**MITRE ATT&CK:** T1595.001 Active Scanning: Scanning IP Blocks · **Verdict:** true_positive · **Confidence:** High

**Next steps:**
1. Confirm 10.0.5.20 has no successful inbound sessions from 203.0.113.99 in the firewall logs
1. Check whether 203.0.113.99 appears in threat intelligence feeds or other alerts
1. Verify no exposed service on 10.0.5.20 is reachable from the internet, for example with an external scan
1. Close as blocked reconnaissance if nothing else is found

### A013: 🟢 Low · Authorised activity

**Summary:** The vulnerability scanner VS-SCAN-01 (service account svc_nessus, 10.0.9.15) scanned 1000 TCP ports across 10.0.20.0/24 within 15 minutes. The firewall allowed the traffic, and the log shows it is the scheduled Weekly-Vuln-Scan job under approved change CHG-1042, which covers this Friday 19:00-23:00 UTC window.

**Why this severity:** The scan is a scheduled, approved activity from a known scanner within its authorised change window, so it is routine network noise.

**MITRE ATT&CK:** N/A N/A · **Verdict:** false_positive · **Confidence:** High

**Next steps:**
1. Confirm the scan source 10.0.9.15 and target range 10.0.20.0/24 match CHG-1042
1. Check that the scan ran inside the approved window (Fri 19:00-23:00 UTC)
1. Close the alert and reference CHG-1042

### A014: 🟢 Low · Authentication error

**Summary:** User h.braun had three failed interactive logons on WS-LEG-002 within 40 seconds, all from the loopback address, and then one successful logon. This is the usual pattern of a user mistyping their password at the console and then getting it right.

**Why this severity:** Three failures in 40 seconds from a local console, followed by success, is consistent with a user typing their password wrong. It is too small and too local to indicate brute force.

**MITRE ATT&CK:** N/A N/A · **Verdict:** false_positive · **Confidence:** High

**Next steps:**
1. Check whether h.braun has other failed logons on WS-LEG-002 or other hosts in the past 24 hours
1. Confirm with the user if needed, and close the alert

### A015: 🟢 Low · Authorised activity

**Summary:** it.admin.lena created the account n.yilmaz on DC-01 and added it to the Remote Desktop Users group from IT-ADM-01. The description cites onboarding ticket HR-2291 for a new starter.

**Why this severity:** The log references a documented HR onboarding ticket and an expected admin account, so the account creation looks authorised.

**MITRE ATT&CK:** N/A N/A · **Verdict:** false_positive · **Confidence:** Medium

**Next steps:**
1. Confirm HR-2291 exists and matches the new starter n.yilmaz
1. Check that it.admin.lena is an authorised administrator and that IT-ADM-01 is the expected admin workstation
1. Verify that Remote Desktop Users membership is part of the approved role for this starter
