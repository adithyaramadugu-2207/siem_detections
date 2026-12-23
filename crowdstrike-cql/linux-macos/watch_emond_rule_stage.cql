// Description: A temporary property list is copied to the macOS event monitor rules directory.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An active legacy event monitor may execute the staged rule.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Restrict to hosts with emond present and check the loaded rule.
// MITRE ATT&CK: T1546.014
// Enterprise visibility: Partial
// Related YARA-L rule: watch_emond_rule_stage

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\s\/tmp\//i
| CommandLine=/\s(\/private)?\/etc\/emond\.d\/rules(\/|\s|$)/i
| CommandLine=/\.plist/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
