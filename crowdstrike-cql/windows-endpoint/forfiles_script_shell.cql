// Description: Forfiles references encoded PowerShell in a command action.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1202
// Technique scope: Indirect Command Execution (Partial)
// Rule name: Forfiles references encoded PowerShell in a command action
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: forfiles_references_encoded_powershell_in_a_command_action
// Severity: HIGH
// Rationale: A file selection utility can obscure script execution.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Inspect child telemetry and approved maintenance jobs.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)forfiles\.exe$/i
| CommandLine=/\s+\/c\s+/i
| CommandLine=/powershell/i
| CommandLine=/-enc/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
