// Description: UPX requests high compression on a temporary path.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1027.002
// Technique scope: Software Packing (Direct)
// Rule name: UPX requests high compression on a temporary path
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: upx_requests_high_compression_on_a_temporary_path
// Severity: MEDIUM
// Rationale: Packing can obscure executable structure outside the release pipeline.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Exclude verified build tooling and confirm the output is a packed executable.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)upx$/i
| CommandLine=/--best/i
| CommandLine=/\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
