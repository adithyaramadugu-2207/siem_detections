// Description: Boot configuration requests minimal Safe Mode.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1688
// Technique scope: Safe Mode Boot (Direct)
// Rule name: Boot configuration requests minimal Safe Mode
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: boot_configuration_requests_minimal_safe_mode
// Severity: HIGH
// Rationale: Minimal boot can interrupt security monitoring.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Exclude approved repair windows and verify subsequent boot state.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])bcdedit\.exe$/i
| CommandLine=/\/set/i
| CommandLine=/safeboot/i
| CommandLine=/minimal/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
