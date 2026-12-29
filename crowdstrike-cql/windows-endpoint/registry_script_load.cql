// Description: PowerShell references a user registry read, decoding and expression evaluation.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1027.011
// Technique scope: Fileless Storage (Partial)
// Rule name: PowerShell references a user registry read, decoding and expression evaluation
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_a_user_registry_read_decoding_and_expression_evaluation
// Severity: HIGH
// Rationale: Registry-backed code can run without a script on disk.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Confirm registry value provenance and data flow in approved automation.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/Get-ItemProperty/i
| CommandLine=/HKCU:/i
| CommandLine=/FromBase64String/i
| CommandLine=/Invoke-Expression/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
