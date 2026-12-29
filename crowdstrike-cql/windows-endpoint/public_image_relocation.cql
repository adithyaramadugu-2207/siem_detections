// Description: PowerShell references moving and launching an executable across public and temporary locations.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1070.010
// Technique scope: Relocate Malware (Partial)
// Rule name: PowerShell references moving and launching an executable across public and temporary locations
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_moving_and_launching_an_executable_across_public_and_temporary_locations
// Severity: MEDIUM
// Rationale: Relocation may remove evidence from the original delivery path.
// Source: Windows process creation with full image path, host and command line.
// Tuning: Exclude installers and verify identical digests and the actual move direction.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 event_platform=Win
| ImageFileName=/(^|[\\\/])powershell\.exe$/i
| CommandLine=/Move-Item/i
| CommandLine=/\\Users\\Public/i
| CommandLine=/AppData\\Local\\Temp/i
| CommandLine=/\.exe/i
| CommandLine=/Start-Process/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
