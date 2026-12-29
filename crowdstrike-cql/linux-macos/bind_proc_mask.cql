// Description: Bind mount references the null device and a procfs path.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1564.013
// Technique scope: Bind Mounts (Partial)
// Rule name: Bind mount references the null device and a procfs path
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: bind_mount_references_the_null_device_and_a_procfs_path
// Severity: HIGH
// Rationale: A procfs entry may become hidden from inspection.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Check mount direction, namespaces and legitimate container isolation.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)mount$/i
| CommandLine=/--bind/i
| CommandLine=/\/dev\/null/i
| CommandLine=/\/proc\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
