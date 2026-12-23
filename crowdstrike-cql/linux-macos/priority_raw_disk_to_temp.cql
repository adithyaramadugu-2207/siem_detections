// Description: Disk copying utility reads a whole disk device into temporary storage.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Raw device access can bypass normal file access controls.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Check authorized imaging and recovery jobs and verify bytes actually read.
// MITRE ATT&CK: T1006
// Enterprise visibility: Direct
// Related YARA-L rule: priority_raw_disk_to_temp

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)dd$/i
| CommandLine=/\sif=\/dev\/(sd[a-z]|nvme[0-9]+n[0-9]+)(\s|$)/i
| CommandLine=/\s+of=\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
