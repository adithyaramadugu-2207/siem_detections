// Description: SQLite utility attempts to update an authorization decision in a macOS privacy database.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1548.006
// Technique scope: TCC Manipulation (Partial)
// Rule name: SQLite utility attempts to update an authorization decision in a macOS privacy database
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: sqlite_utility_attempts_to_update_an_authorization_decision_in_a_macos_privacy_database
// Severity: HIGH
// Rationale: An altered decision could give software access to protected resources.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Confirm database write success and compare service grants against managed policy.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)sqlite3$/i
| CommandLine=/com\.apple\.TCC\/TCC\.db/i
| CommandLine=/update\s+access/i
| CommandLine=/auth_value/i
| CommandLine=/kTCCService/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
