// Description: PowerShell appends to a profile in a command referencing Base64 decoding.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A profile change may persist code across interactive sessions.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Confirm the actual file write and inspect managed profile bootstrap tasks.
// MITRE ATT&CK: T1546.013
// Enterprise visibility: Partial
// Related YARA-L rule: signal_profile_append

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Add-Content/i
| CommandLine=/\\WindowsPowerShell\\/i
| CommandLine=/profile\.ps1\b/i
| CommandLine=/FromBase64String/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
