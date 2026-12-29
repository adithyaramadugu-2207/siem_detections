// Description: Symbol removal targets an artifact under shared memory.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1027.008
// Technique scope: Stripped Payloads (Direct)
// Rule name: Symbol removal targets an artifact under shared memory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: symbol_removal_targets_an_artifact_under_shared_memory
// Severity: HIGH
// Rationale: Stripping symbols from a transient executable can hinder analysis.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Verify ELF provenance and exclude authorized build workers.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)strip$/i
| CommandLine=/--strip-all/i
| CommandLine=/\/dev\/shm\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
