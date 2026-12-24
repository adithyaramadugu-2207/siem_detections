// Description: Quiet shim database installation references a temporary file.
// CVE: No specific CVE mapped
// Rule name: Quiet shim database installation references a temporary file
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: quiet_shim_database_installation_references_a_temporary_file
// Severity: HIGH
// Rationale: Installed compatibility shims can change how trusted programs execute.
// Source: Windows process creation with host, image path and complete arguments.
// Tuning: Check packaging systems and validate the database registration and targeted binaries.
// MITRE ATT&CK: T1546.011
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)sdbinst\.exe$/i
| CommandLine=/\s+-q\s+/i
| CommandLine=/\\Temp\\/i
| CommandLine=/\.sdb\b/i
| CommandLine!=/\s-u\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
