// Description: Registry utility enables startup loading for an Outlook COM add-in.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1137.006
// Technique scope: Add-ins (Direct)
// Rule name: Registry utility enables startup loading for an Outlook COM add-in
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_utility_enables_startup_loading_for_an_outlook_com_add_in
// Severity: HIGH
// Rationale: An add-in configured for startup can persist code under the mailbox user.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Verify the add-in publisher and confirm actual loading in classic Outlook.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Microsoft\\Office\\Outlook\\Addins\\/i
| CommandLine=/\/v\s+LoadBehavior/i
| CommandLine=/REG_DWORD/i
| CommandLine=/\s\/d\s+3(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
