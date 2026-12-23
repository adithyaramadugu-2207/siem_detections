// Description: PowerShell references a named file stream in shared storage.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Alternate streams can hide content from ordinary file listings.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Inspect the actual stream name and exclude legitimate origin metadata.
// MITRE ATT&CK: T1564.004
// Enterprise visibility: Partial
// Related YARA-L rule: p2_public_named_stream

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Set-Content/i
| CommandLine=/\s+-Stream\s+/i
| CommandLine=/\\Users\\Public/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
