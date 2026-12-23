// Description: A per-user text file open handler redirects to PowerShell.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Opening an ordinary text document may invoke a shell.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check effective file association and approved editor wrappers.
// MITRE ATT&CK: T1546.001
// Enterprise visibility: Partial
// Related YARA-L rule: watch_user_text_handler

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)reg\.exe$/i
| CommandLine=/\s+add\s+/i
| CommandLine=/HKCU\\Software\\Classes\\txtfile\\shell\\open\\command/i
| CommandLine=/\s+\/ve\s+/i
| CommandLine=/\s+\/d\s+/i
| CommandLine=/powershell\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
