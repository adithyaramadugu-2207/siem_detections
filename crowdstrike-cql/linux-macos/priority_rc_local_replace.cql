// Description: A temporary file is copied over the system rc.local startup script.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Enabled legacy boot hooks can run staged code at startup.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Verify configuration management and whether rc-local compatibility is enabled.
// MITRE ATT&CK: T1037.004
// Enterprise visibility: Direct
// Related YARA-L rule: priority_rc_local_replace

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\s\/tmp\//i
| CommandLine=/\s\/etc\/rc\.local\s*$/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
