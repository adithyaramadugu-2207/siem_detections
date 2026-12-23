// Description: Boot configuration utility requests Windows test signing.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Test signing can permit drivers outside normal production signing controls.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Scope to production assets and check approved driver testing and effective boot state.
// MITRE ATT&CK: T1553.006
// Enterprise visibility: Direct
// Related YARA-L rule: watch_test_signing_enabled

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)bcdedit\.exe$/i
| CommandLine=/\s[-\/]set\s/i
| CommandLine=/\stestSigning\s+on(\s|$)/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
