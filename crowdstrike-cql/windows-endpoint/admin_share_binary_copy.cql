// Description: Robocopy references recursive executable copying and a Windows administrative share.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1570
// Technique scope: Lateral Tool Transfer (Partial)
// Rule name: Robocopy references recursive executable copying and a Windows administrative share
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: robocopy_references_recursive_executable_copying_and_a_windows_administrative_share
// Severity: HIGH
// Rationale: Executable movement over administrative shares can support lateral activity.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify source and destination, successful writes and authorized deployment tooling.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)robocopy\.exe$/i
| CommandLine=/\\ADMIN\$/i
| CommandLine=/\*\.exe/i
| CommandLine=/\s+\/s/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
