// Description: Registry console requests the Winlogon default password value.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1552.002
// Technique scope: Credentials in Registry (Direct)
// Rule name: Registry console requests the Winlogon default password value
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: registry_console_requests_the_winlogon_default_password_value
// Severity: HIGH
// Rationale: A targeted read may expose an automatic logon credential.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Verify compliance scanners and recovery workflows. Do not export values.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+query\s+/i
| CommandLine=/\\Winlogon/i
| CommandLine=/\/v\s+DefaultPassword(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
