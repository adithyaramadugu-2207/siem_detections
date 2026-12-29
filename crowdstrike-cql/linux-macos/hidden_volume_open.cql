// Description: A volume utility references a hidden container in temporary storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1564.005
// Technique scope: Hidden File System (Partial)
// Rule name: Volume utility references a hidden container in temporary storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, event_platform, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: volume_utility_references_a_hidden_container_in_temporary_storage
// Severity: MEDIUM
// Rationale: A concealed volume can hide staged artifacts.
// Source: Linux process creation with full image path, host and command line.
// Tuning: Exclude authorized forensic mounts and verify the resulting device mapping.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2 event_platform=Lin
| ImageFileName=/(^|[\\\/])cryptsetup$/i
| CommandLine=/open/i
| CommandLine=/--type tcrypt/i
| CommandLine=/--tcrypt-hidden/i
| CommandLine=/\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
