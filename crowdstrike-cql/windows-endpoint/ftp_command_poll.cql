// Description: PowerShell references FTP downloads and uploads alongside dynamic execution and a sleep interval.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1071.002
// Technique scope: File Transfer Protocols (Partial)
// Rule name: PowerShell references FTP downloads and uploads alongside dynamic execution and a sleep interval
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_ftp_downloads_and_uploads_alongside_dynamic_execution_and_a_sleep_interval
// Severity: HIGH
// Rationale: The combination suggests repeated task retrieval and result transfer.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude managed transfer agents and verify FTP commands and repeated traffic to the same peer.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/ftp:\/\//i
| CommandLine=/DownloadString/i
| CommandLine=/Invoke-Expression/i
| CommandLine=/UploadString/i
| CommandLine=/Start-Sleep/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
