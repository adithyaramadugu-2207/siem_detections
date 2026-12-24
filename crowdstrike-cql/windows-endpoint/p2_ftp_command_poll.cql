// Description: PowerShell references FTP downloads and uploads alongside dynamic execution and a sleep interval.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: The combination suggests repeated task retrieval and result transfer.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude managed transfer agents and verify FTP commands and repeated traffic to the same peer.
// MITRE ATT&CK: T1071.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_ftp_command_poll

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/ftp:\/\//i
| CommandLine=/DownloadString/i
| CommandLine=/Invoke-Expression/i
| CommandLine=/UploadString/i
| CommandLine=/Start-Sleep/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
