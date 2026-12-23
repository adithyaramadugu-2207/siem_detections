// Description: Disk copying utility targets a numbered process memory file with input from temporary storage.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A direct memory write request can alter another process.
// Source: Unix process creation with host, image path and complete arguments.
// Tuning: Verify write success and source ownership. Review authorized debugging and forensic activity.
// MITRE ATT&CK: T1055.009
// Enterprise visibility: Partial
// Related YARA-L rule: detect_proc_memory_write

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)dd$/i
| CommandLine=/\sof=\/proc\/[1-9][0-9]*\/mem(\s|$)/i
| CommandLine=/\sif=\/tmp\/\S+/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
