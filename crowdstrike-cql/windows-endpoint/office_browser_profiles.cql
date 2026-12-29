// Description: Office launches PowerShell referencing Chrome profile directory enumeration.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1217
// Technique scope: Browser Information Discovery (Partial)
// Rule name: Office launches PowerShell referencing Chrome profile directory enumeration
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, ParentBaseFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: office_launches_powershell_referencing_chrome_profile_directory_enumeration
// Severity: MEDIUM
// Rationale: Browser inventory can identify active profiles for further access.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm the effective path and approved profile migration tooling.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Get-ChildItem/i
| CommandLine=/Google\\Chrome\\User\s+Data/i
| CommandLine=/Profile/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
