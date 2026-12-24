// Description: PowerShell references TCP access and six-bit symbol reconstruction alongside dynamic execution.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A script may decode tasking with a custom character map.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude encoding tests and confirm the alphabet is nonstandard and applied to received bytes.
// MITRE ATT&CK: T1132.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_tcp_symbol_remap

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/TcpClient/i
| CommandLine=/GetStream/i
| CommandLine=/ToCharArray/i
| CommandLine=/IndexOf\(/i
| CommandLine=/ -shl 6/i
| CommandLine=/ -bor /i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
