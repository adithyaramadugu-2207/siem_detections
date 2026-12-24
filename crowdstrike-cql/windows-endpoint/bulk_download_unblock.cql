// Description: PowerShell combines recursive Downloads enumeration with file unblocking.
// CVE: No specific CVE mapped
// Rule name: PowerShell combines recursive Downloads enumeration with file unblocking
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_combines_recursive_downloads_enumeration_with_file_unblocking
// Severity: MEDIUM
// Rationale: Bulk removal of Internet origin markings can undermine first-run protections.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check developer archive setup and verify the affected files lost their origin markers.
// MITRE ATT&CK: T1553.005
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Get-ChildItem/i
| CommandLine=/\\Downloads/i
| CommandLine=/-Recurse/i
| CommandLine=/Unblock-File/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
