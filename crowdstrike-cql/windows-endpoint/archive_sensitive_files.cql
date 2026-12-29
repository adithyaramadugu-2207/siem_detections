// Description: 7-Zip requests password protected archive creation involving Documents.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1560.001
// Technique scope: Archive via Utility (Partial)
// Rule name: 7-Zip requests password protected archive creation involving Documents
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: archive_7_zip_requests_password_protected_archive_creation_involving_documents
// Severity: MEDIUM
// Rationale: Protected staging may precede file transfer.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Check approved backup tools and avoid copying command lines with passwords.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])7z\.exe$/i
| CommandLine=/ a /i
| CommandLine=/ -p/i
| CommandLine=/\.7z/i
| CommandLine=/Documents/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
