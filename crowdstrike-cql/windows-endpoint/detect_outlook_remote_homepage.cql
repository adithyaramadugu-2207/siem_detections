// Description: Registry utility assigns an HTTP home page to the Outlook Inbox.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Classic Outlook can load remote content when a user views the folder.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check legacy Outlook policy, intranet portals and effective rendering settings.
// MITRE ATT&CK: T1137.004
// Enterprise visibility: Direct
// Related YARA-L rule: detect_outlook_remote_homepage

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Microsoft\\Office/i
| CommandLine=/\\Outlook\\WebView\\Inbox/i
| CommandLine=/\/v\s+URL\s/i
| CommandLine=/\/d\s+"?http:\/\/[^\/\s"]+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
