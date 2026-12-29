// Description: Boot configuration utility requests Windows test signing.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1553.006
// Technique scope: Code Signing Policy Modification (Direct)
// Rule name: Boot configuration utility requests Windows test signing
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: boot_configuration_utility_requests_windows_test_signing
// Severity: HIGH
// Rationale: Test signing can permit drivers outside normal production signing controls.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Scope to production assets and check approved driver testing and effective boot state.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)bcdedit\.exe$/i
| CommandLine=/\s[-\/]set\s/i
| CommandLine=/\stestSigning\s+on(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
