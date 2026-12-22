// Description: Registry console requests the Winlogon default password value.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A targeted read may expose an automatic logon credential.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Verify compliance scanners and recovery workflows. Do not export values.
// MITRE ATT&CK: T1552.002
// Enterprise visibility: Direct
// Related YARA-L rule: gap_winlogon_password_query

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+query\s+/i
| CommandLine=/\\Winlogon/i
| CommandLine=/\/v\s+DefaultPassword(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
