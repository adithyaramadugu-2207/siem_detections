// Description: 7-Zip requests password protected archive creation involving Documents.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Protected staging may precede file transfer.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Check approved backup tools and avoid copying command lines with passwords.
// MITRE ATT&CK: T1560.001
// Enterprise visibility: Partial
// Related YARA-L rule: v20_archive_sensitive_files

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])7z\.exe$/i
| CommandLine=/ a /i
| CommandLine=/ -p/i
| CommandLine=/\.7z/i
| CommandLine=/Documents/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
