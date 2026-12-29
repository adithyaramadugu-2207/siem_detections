// Description: Copy arguments reference shared memory and a hidden temporary path.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1564.001
// Technique scope: Hidden Files and Directories (Partial)
// Rule name: Copy arguments reference shared memory and a hidden temporary path
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: copy_arguments_reference_shared_memory_and_a_hidden_temporary_path
// Severity: MEDIUM
// Rationale: A hidden destination can conceal staged material.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Verify source and destination ordering and exclude build jobs.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\/dev\/shm\//i
| CommandLine=/\/tmp\/\./i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
