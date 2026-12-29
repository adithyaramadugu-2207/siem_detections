// Description: A temporary property list is copied to the macOS event monitor rules directory.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1546.014
// Technique scope: Emond (Partial)
// Rule name: Temporary property list is copied to the macOS event monitor rules directory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: temporary_property_list_is_copied_to_the_macos_event_monitor_rules_directory
// Severity: HIGH
// Rationale: An active legacy event monitor may execute the staged rule.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Restrict to hosts with emond present and check the loaded rule.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\s\/tmp\//i
| CommandLine=/\s(\/private)?\/etc\/emond\.d\/rules(\/|\s|$)/i
| CommandLine=/\.plist/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
