// Description: Directory Service marks a local account as hidden.
// CVE: No specific CVE mapped
// Rule name: Directory Service marks a local account as hidden
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux or macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: directory_service_marks_a_local_account_as_hidden
// Severity: HIGH
// Rationale: Hiding an account can conceal persistent access.
// Source: macos process creation with host, target image and arguments.
// Tuning: Validate management service accounts against provisioning records.
// MITRE ATT&CK: T1564.002
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)dscl$/i
| CommandLine=/\s+-create\s+/i
| CommandLine=/\/Users\//i
| CommandLine=/IsHidden\s+1/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
