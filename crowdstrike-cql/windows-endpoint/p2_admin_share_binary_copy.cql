// Description: Robocopy references recursive executable copying and a Windows administrative share.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Executable movement over administrative shares can support lateral activity.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify source and destination, successful writes and authorized deployment tooling.
// MITRE ATT&CK: T1570
// Enterprise visibility: Partial
// Related YARA-L rule: p2_admin_share_binary_copy

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)robocopy\.exe$/i
| CommandLine=/\\ADMIN\$/i
| CommandLine=/\*\.exe/i
| CommandLine=/\s+\/s/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
