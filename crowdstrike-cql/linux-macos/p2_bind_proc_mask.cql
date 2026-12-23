// Description: Bind mount references the null device and a procfs path.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A procfs entry may become hidden from inspection.
// Source: linux process creation with host, target image and arguments.
// Tuning: Check mount direction, namespaces and legitimate container isolation.
// MITRE ATT&CK: T1564.013
// Enterprise visibility: Partial
// Related YARA-L rule: p2_bind_proc_mask

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)mount$/i
| CommandLine=/--bind/i
| CommandLine=/\/dev\/null/i
| CommandLine=/\/proc\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
