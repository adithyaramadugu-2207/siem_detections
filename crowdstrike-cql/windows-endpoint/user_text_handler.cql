// Description: A per-user text file open handler redirects to PowerShell.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.001
// Technique scope: Change Default File Association (Partial)
// Rule name: Per-user text file open handler redirects to PowerShell
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: per_user_text_file_open_handler_redirects_to_powershell
// Severity: HIGH
// Rationale: Opening an ordinary text document may invoke a shell.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check effective file association and approved editor wrappers.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/HKCU\\Software\\Classes\\txtfile\\shell\\open\\command/i
| CommandLine=/\s+\/ve\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/powershell\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
