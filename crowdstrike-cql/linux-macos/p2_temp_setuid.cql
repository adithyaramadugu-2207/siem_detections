// Description: Chmod requests a set-user-ID bit on a temporary file.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Execution may inherit file owner privileges.
// Source: linux process creation with host, target image and arguments.
// Tuning: Verify ownership, mount options and authorized testing.
// MITRE ATT&CK: T1222.002
// Enterprise visibility: Direct
// Related YARA-L rule: p2_temp_setuid

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)chmod$/i
| CommandLine=/\s+u\+s\s+/i
| CommandLine=/\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
