// Description: PowerShell references a right-to-left override in an executable rename operation.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1036.002
// Technique scope: Right-to-Left Override (Partial)
// Rule name: PowerShell references a right-to-left override in an executable rename operation
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_a_right_to_left_override_in_an_executable_rename_operation
// Severity: HIGH
// Rationale: A rendered filename may conceal the real extension.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify original Unicode code points and actual filename changes and exclude test suites.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Rename-Item/i
| CommandLine=/\[char\]0x202E/i
| CommandLine=/\.exe/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
