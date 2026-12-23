// Description: Shred requests removal of files under the system log directory.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Destructive log cleanup can erase incident evidence.
// Source: linux process creation with host, target image and arguments.
// Tuning: Verify retention policy and the list of files actually removed.
// MITRE ATT&CK: T1070.004
// Enterprise visibility: Direct
// Related YARA-L rule: p2_audit_file_shred

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)shred$/i
| CommandLine=/\s+-u\s+/i
| CommandLine=/\/var\/log\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
