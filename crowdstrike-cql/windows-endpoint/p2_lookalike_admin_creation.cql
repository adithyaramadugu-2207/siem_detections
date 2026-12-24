// Description: PowerShell references creating an administrator lookalike and changing local administrator membership.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A near duplicate privileged identity can evade visual review.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Check approved recovery accounts and confirm the exact new name and group member SID.
// MITRE ATT&CK: T1036.010
// Enterprise visibility: Partial
// Related YARA-L rule: p2_lookalike_admin_creation

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/New\-LocalUser/i
| CommandLine=/\-Name Administrat0r/i
| CommandLine=/Add\-LocalGroupMember/i
| CommandLine=/Administrators/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
