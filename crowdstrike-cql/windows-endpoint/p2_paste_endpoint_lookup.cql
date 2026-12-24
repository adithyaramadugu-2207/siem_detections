// Description: PowerShell references a raw paste lookup alongside TCP connection and dynamic execution.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A public paste can supply a changing control endpoint.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude test harnesses and confirm the paste returned the actual connection destination.
// MITRE ATT&CK: T1102.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_paste_endpoint_lookup

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/pastebin\.com\/raw\//i
| CommandLine=/DownloadString/i
| CommandLine=/TcpClient/i
| CommandLine=/\.Connect\(/i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
