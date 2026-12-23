// Description: Recursive spreadsheet copy arguments reference documents and a remote public profile.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An administrative share can aggregate sensitive data from multiple workstations.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check source order, file transfer direction and approved migrations.
// MITRE ATT&CK: T1074.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_admin_share_stage

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)robocopy\.exe$/i
| CommandLine=/\\Documents/i
| CommandLine=/\\C\$\\Users\\Public/i
| CommandLine=/\*\.xlsx/i
| CommandLine=/\s+\/s/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
