// Description: PowerShell references a named file stream in shared storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1564.004
// Technique scope: NTFS File Attributes (Partial)
// Rule name: PowerShell references a named file stream in shared storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_a_named_file_stream_in_shared_storage
// Severity: HIGH
// Rationale: Alternate streams can hide content from ordinary file listings.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Inspect the actual stream name and exclude legitimate origin metadata.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Set-Content/i
| CommandLine=/\s+-Stream\s+/i
| CommandLine=/\\Users\\Public/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
