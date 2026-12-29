// Description: PowerShell appends to a profile in a command referencing Base64 decoding.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.013
// Technique scope: PowerShell Profile (Partial)
// Rule name: PowerShell appends to a profile in a command referencing Base64 decoding
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_appends_to_a_profile_in_a_command_referencing_base64_decoding
// Severity: HIGH
// Rationale: A profile change may persist code across interactive sessions.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Confirm the actual file write and inspect managed profile bootstrap tasks.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Add-Content/i
| CommandLine=/\\WindowsPowerShell\\/i
| CommandLine=/profile\.ps1\b/i
| CommandLine=/FromBase64String/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
