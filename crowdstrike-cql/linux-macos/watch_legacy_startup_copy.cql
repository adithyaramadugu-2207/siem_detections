// Description: A temporary directory is recursively copied into legacy macOS StartupItems.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A startup bundle can run during boot on supported systems.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Check legacy support and actual bundle contents against installer history.
// MITRE ATT&CK: T1037.005
// Enterprise visibility: Partial
// Related YARA-L rule: watch_legacy_startup_copy

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\s-R\s/i
| CommandLine=/\s\/tmp\//i
| CommandLine=/\s\/Library\/StartupItems(\/|\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
