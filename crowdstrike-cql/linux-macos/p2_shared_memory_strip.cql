// Description: Symbol removal targets an artifact under shared memory.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Stripping symbols from a transient executable can hinder analysis.
// Source: linux process creation with host, target image and arguments.
// Tuning: Verify ELF provenance and exclude authorized build workers.
// MITRE ATT&CK: T1027.008
// Enterprise visibility: Direct
// Related YARA-L rule: p2_shared_memory_strip

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)strip$/i
| CommandLine=/--strip-all/i
| CommandLine=/\/dev\/shm\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
