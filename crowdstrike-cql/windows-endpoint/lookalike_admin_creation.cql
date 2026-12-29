// Description: PowerShell references creating an administrator lookalike and changing local administrator membership.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1036.010
// Technique scope: Masquerade Account Name (Partial)
// Rule name: PowerShell references creating an administrator lookalike and changing local administrator membership
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_creating_an_administrator_lookalike_and_changing_local_administrator_membership
// Severity: HIGH
// Rationale: A near duplicate privileged identity can evade visual review.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Check approved recovery accounts and confirm the exact new name and group member SID.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/New\-LocalUser/i
| CommandLine=/\-Name Administrat0r/i
| CommandLine=/Add\-LocalGroupMember/i
| CommandLine=/Administrators/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
