// Description: Steghide requests embedding a file in a carrier with temporary storage involved.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1027.003
// Technique scope: Steganography (Direct)
// Rule name: Steghide requests embedding a file in a carrier with temporary storage involved
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: steghide_requests_embedding_a_file_in_a_carrier_with_temporary_storage_involved
// Severity: HIGH
// Rationale: Content can be concealed inside a benign-looking media file.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Review forensic training activity and verify carrier creation without projecting command arguments.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)steghide$/i
| CommandLine=/\s+embed\s+/i
| CommandLine=/\s+-cf\s+/i
| CommandLine=/\s+-ef\s+/i
| CommandLine=/\/tmp\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
