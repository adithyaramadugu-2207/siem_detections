// Description: Disk copying utility targets a numbered process memory file with input from temporary storage.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1055.009
// Technique scope: Proc Memory (Partial)
// Rule name: Disk copying utility targets a numbered process memory file with input from temporary storage
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Unix
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: disk_copying_utility_targets_a_numbered_process_memory_file_with_input_from_temporary_storage
// Severity: HIGH
// Rationale: A direct memory write request can alter another process.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Verify write success and source ownership. Review authorized debugging and forensic activity.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)dd$/i
| CommandLine=/\sof=\/proc\/[1-9][0-9]*\/mem(\s|$)/i
| CommandLine=/\sif=\/tmp\/\S+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
