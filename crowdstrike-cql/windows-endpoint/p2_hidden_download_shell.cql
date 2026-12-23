// Description: Hidden PowerShell references HTTP content retrieval.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Hidden retrieval can conceal remote script activity.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify signed deployment tools and inspect the destination.
// MITRE ATT&CK: T1564.003
// Enterprise visibility: Partial
// Related YARA-L rule: p2_hidden_download_shell

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/-WindowStyle\s+Hidden/i
| CommandLine=/DownloadString/i
| CommandLine=/http/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
