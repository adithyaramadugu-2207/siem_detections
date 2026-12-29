// Description: A copy references temporary storage and a macOS resource fork.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1564.009
// Technique scope: Resource Forking (Partial)
// Rule name: Copy references temporary storage and a macOS resource fork
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux or macOS
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: copy_references_temporary_storage_and_a_macos_resource_fork
// Severity: MEDIUM
// Rationale: Alternate file content can escape normal inspection.
// Source: macos process creation with host, target image and arguments.
// Tuning: Check copy direction and legacy packaging tools.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\/tmp\//i
| CommandLine=/\/\.\.namedfork\/rsrc/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
