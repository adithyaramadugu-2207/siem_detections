// Description: Directory Service marks a local account as hidden.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Hiding an account can conceal persistent access.
// Source: macos process creation with host, target image and arguments.
// Tuning: Validate management service accounts against provisioning records.
// MITRE ATT&CK: T1564.002
// Enterprise visibility: Direct
// Related YARA-L rule: p2_hidden_local_account

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)dscl$/i
| CommandLine=/\s+-create\s+/i
| CommandLine=/\/Users\//i
| CommandLine=/IsHidden\s+1/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
