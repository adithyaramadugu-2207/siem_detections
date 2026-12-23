// Description: Registry utility enables startup loading for an Outlook COM add-in.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An add-in configured for startup can persist code under the mailbox user.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Verify the add-in publisher and confirm actual loading in classic Outlook.
// MITRE ATT&CK: T1137.006
// Enterprise visibility: Direct
// Related YARA-L rule: signal_outlook_addin_load

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/\\Microsoft\\Office\\Outlook\\Addins\\/i
| CommandLine=/\/v\s+LoadBehavior/i
| CommandLine=/REG_DWORD/i
| CommandLine=/\s\/d\s+3(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
