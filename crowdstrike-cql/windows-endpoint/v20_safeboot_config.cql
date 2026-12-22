// Description: Boot configuration requests minimal Safe Mode.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Minimal boot can interrupt security monitoring.
// Source: Process creation with complete executable path, host and arguments.
// Tuning: Exclude approved repair windows and verify subsequent boot state.
// MITRE ATT&CK: T1688
// Enterprise visibility: Direct
// Related YARA-L rule: v20_safeboot_config

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|[\\\/])bcdedit\.exe$/i
| CommandLine=/\/set/i
| CommandLine=/safeboot/i
| CommandLine=/minimal/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
