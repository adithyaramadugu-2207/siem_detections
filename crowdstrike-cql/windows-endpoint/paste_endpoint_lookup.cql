// Description: PowerShell references a raw paste lookup alongside TCP connection and dynamic execution.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1102.001
// Technique scope: Dead Drop Resolver (Partial)
// Rule name: PowerShell references a raw paste lookup alongside TCP connection and dynamic execution
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_a_raw_paste_lookup_alongside_tcp_connection_and_dynamic_execution
// Severity: HIGH
// Rationale: A public paste can supply a changing control endpoint.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude test harnesses and confirm the paste returned the actual connection destination.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/pastebin\.com\/raw\//i
| CommandLine=/DownloadString/i
| CommandLine=/TcpClient/i
| CommandLine=/\.Connect\(/i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
