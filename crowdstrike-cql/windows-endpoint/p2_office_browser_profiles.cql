// Description: Office launches PowerShell referencing Chrome profile directory enumeration.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Browser inventory can identify active profiles for further access.
// Source: Windows process creation with host, target image and arguments. Requires the immediate Office parent image.
// Tuning: Confirm the effective path and approved profile migration tooling.
// MITRE ATT&CK: T1217
// Enterprise visibility: Partial
// Related YARA-L rule: p2_office_browser_profiles

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| ParentBaseFileName=/^(winword|excel|powerpnt|outlook)\.exe$/i
| CommandLine=/Get-ChildItem/i
| CommandLine=/Google\\Chrome\\User\s+Data/i
| CommandLine=/Profile/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
