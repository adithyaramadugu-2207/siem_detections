// Description: A headless virtual machine command references a drive and shared memory.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1564.006
// Technique scope: Run Virtual Instance (Partial)
// Rule name: Headless virtual machine command references a drive and shared memory
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: headless_virtual_machine_command_references_a_drive_and_shared_memory
// Severity: HIGH
// Rationale: Temporary guest storage may hide activity from host-only monitoring.
// Source: Linux process creation with host, target image and arguments.
// Tuning: Check guest start, actual drive location and approved test runners.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\/)qemu\-system\-x86_64$/i
| CommandLine=/-nographic/i
| CommandLine=/-drive/i
| CommandLine=/\/dev\/shm\//i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
