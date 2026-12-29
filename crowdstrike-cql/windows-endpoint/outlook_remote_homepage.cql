// Description: Registry utility assigns an HTTP home page to the Outlook Inbox.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1137.004
// Technique scope: Outlook Home Page (Direct)
// Rule name: Registry utility assigns an HTTP home page to the Outlook Inbox
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_utility_assigns_an_http_home_page_to_the_outlook_inbox
// Severity: HIGH
// Rationale: Classic Outlook can load remote content when a user views the folder.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check legacy Outlook policy, intranet portals and effective rendering settings.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Microsoft\\Office/i
| CommandLine=/\\Outlook\\WebView\\Inbox/i
| CommandLine=/\/v\s+URL\s/i
| CommandLine=/\/d\s+"?http:\/\/[^\/\s"]+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
