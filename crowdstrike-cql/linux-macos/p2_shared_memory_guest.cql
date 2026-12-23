// Description: A headless virtual machine command references a drive and shared memory.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Temporary guest storage may hide activity from host-only monitoring.
// Source: linux process creation with host, target image and arguments.
// Tuning: Check guest start, actual drive location and approved test runners.
// MITRE ATT&CK: T1564.006
// Enterprise visibility: Partial
// Related YARA-L rule: p2_shared_memory_guest

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)qemu\-system\-x86_64$/i
| CommandLine=/-nographic/i
| CommandLine=/-drive/i
| CommandLine=/\/dev\/shm\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
