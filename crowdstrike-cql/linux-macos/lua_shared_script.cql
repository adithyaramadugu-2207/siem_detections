// Description: Lua references a script in shared memory.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1059.011
// Technique scope: Lua (Direct)
// Rule name: Lua references a script in shared memory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: lua_references_a_script_in_shared_memory
// Severity: HIGH
// Rationale: An ephemeral script can execute outside managed application paths.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Confirm the script argument and exclude development containers.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)lua$/i
| CommandLine=/\s+\/dev\/shm\//i
| CommandLine=/\.lua/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
