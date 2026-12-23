// Description: PowerShell references managed library archive creation and public storage.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: In-process compression can stage files outside normal backup locations.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check actual source and output path and exclude approved export jobs.
// MITRE ATT&CK: T1560.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_managed_zip_staging

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/System\.IO\.Compression\.ZipFile/i
| CommandLine=/CreateFromDirectory/i
| CommandLine=/\\Users\\Public/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
