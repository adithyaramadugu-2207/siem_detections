// Description: PowerShell references a right-to-left override in an executable rename operation.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A rendered filename may conceal the real extension.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify original Unicode code points and actual filename changes and exclude test suites.
// MITRE ATT&CK: T1036.002
// Enterprise visibility: Partial
// Related YARA-L rule: p2_rtl_rename_marker

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Rename-Item/i
| CommandLine=/\[char\]0x202E/i
| CommandLine=/\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
