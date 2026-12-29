// Description: A temporary file is copied over the system rc.local startup script.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1037.004
// Technique scope: RC Scripts (Direct)
// Rule name: Temporary file is copied over the system rc.local startup script
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: temporary_file_is_copied_over_the_system_rc_local_startup_script
// Severity: HIGH
// Rationale: Enabled legacy boot hooks can run staged code at startup.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Verify configuration management and whether rc-local compatibility is enabled.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\s\/tmp\//i
| CommandLine=/\s\/etc\/rc\.local\s*$/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
