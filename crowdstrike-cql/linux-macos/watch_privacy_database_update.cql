// Description: SQLite utility attempts to update an authorization decision in a macOS privacy database.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An altered decision could give software access to protected resources.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Confirm database write success and compare service grants against managed policy.
// MITRE ATT&CK: T1548.006
// Enterprise visibility: Partial
// Related YARA-L rule: watch_privacy_database_update

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)sqlite3$/i
| CommandLine=/com\.apple\.TCC\/TCC\.db/i
| CommandLine=/update\s+access/i
| CommandLine=/auth_value/i
| CommandLine=/kTCCService/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
