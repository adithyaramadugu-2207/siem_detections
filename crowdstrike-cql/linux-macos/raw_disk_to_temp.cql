// Description: Disk copying utility reads a whole disk device into temporary storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1006
// Technique scope: Direct Volume Access (Direct)
// Rule name: Disk copying utility reads a whole disk device into temporary storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: disk_copying_utility_reads_a_whole_disk_device_into_temporary_storage
// Severity: HIGH
// Rationale: Raw device access can bypass normal file access controls.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Check authorized imaging and recovery jobs and verify bytes actually read.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)dd$/i
| CommandLine=/\sif=\/dev\/(sd[a-z]|nvme[0-9]+n[0-9]+)(\s|$)/i
| CommandLine=/\s+of=\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
