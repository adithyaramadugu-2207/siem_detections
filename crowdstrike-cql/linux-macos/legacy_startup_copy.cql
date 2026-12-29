// Description: A temporary directory is recursively copied into legacy macOS StartupItems.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1037.005
// Technique scope: Startup Items (Partial)
// Rule name: Temporary directory is recursively copied into legacy macOS StartupItems
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: temporary_directory_is_recursively_copied_into_legacy_macos_startupitems
// Severity: HIGH
// Rationale: A startup bundle can run during boot on supported systems.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Check legacy support and actual bundle contents against installer history.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\s-R\s/i
| CommandLine=/\s\/tmp\//i
| CommandLine=/\s\/Library\/StartupItems(\/|\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
