// Description: Copy arguments reference shared memory and a hidden temporary path.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: A hidden destination can conceal staged material.
// Source: linux process creation with host, target image and arguments.
// Tuning: Verify source and destination ordering and exclude build jobs.
// MITRE ATT&CK: T1564.001
// Enterprise visibility: Partial
// Related YARA-L rule: p2_linux_hidden_copy

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)cp$/i
| CommandLine=/\/dev\/shm\//i
| CommandLine=/\/tmp\/\./i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
