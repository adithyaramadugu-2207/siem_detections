// Description: Lua references a script in shared memory.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An ephemeral script can execute outside managed application paths.
// Source: linux process creation with host, target image and arguments.
// Tuning: Confirm the script argument and exclude development containers.
// MITRE ATT&CK: T1059.011
// Enterprise visibility: Direct
// Related YARA-L rule: p2_lua_shared_script

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)lua$/i
| CommandLine=/\s+\/dev\/shm\//i
| CommandLine=/\.lua/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
