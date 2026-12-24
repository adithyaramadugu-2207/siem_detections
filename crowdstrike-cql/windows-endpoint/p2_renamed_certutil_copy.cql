// Description: PowerShell references copying the certificate utility to a public service host filename.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A renamed system utility may bypass filename-based monitoring.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Compare original file metadata, source and destination digests and exclude forensic copies.
// MITRE ATT&CK: T1036.003
// Enterprise visibility: Partial
// Related YARA-L rule: p2_renamed_certutil_copy

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Copy-Item/i
| CommandLine=/certutil\.exe/i
| CommandLine=/-Destination/i
| CommandLine=/\\Users\\Public\\svchost\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
