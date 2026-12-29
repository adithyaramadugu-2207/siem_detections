// Description: PowerShell references managed library archive creation and public storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1560.002
// Technique scope: Archive via Library (Partial)
// Rule name: PowerShell references managed library archive creation and public storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_managed_library_archive_creation_and_public_storage
// Severity: HIGH
// Rationale: In-process compression can stage files outside normal backup locations.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check actual source and output path and exclude approved export jobs.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/System\.IO\.Compression\.ZipFile/i
| CommandLine=/CreateFromDirectory/i
| CommandLine=/\\Users\\Public/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
