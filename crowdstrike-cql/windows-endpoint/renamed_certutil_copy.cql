// Description: PowerShell references copying the certificate utility to a public service host filename.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1036.003
// Technique scope: Rename Legitimate Utilities (Partial)
// Rule name: PowerShell references copying the certificate utility to a public service host filename
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_copying_the_certificate_utility_to_a_public_service_host_filename
// Severity: HIGH
// Rationale: A renamed system utility may bypass filename-based monitoring.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Compare original file metadata, source and destination digests and exclude forensic copies.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Copy-Item/i
| CommandLine=/certutil\.exe/i
| CommandLine=/-Destination/i
| CommandLine=/\\Users\\Public\\svchost\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
