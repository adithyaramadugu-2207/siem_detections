// Description: PowerShell references native memory allocation and writes alongside a native thread creation call.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1106
// Technique scope: Native API (Partial)
// Rule name: PowerShell references native memory allocation and writes alongside a native thread creation call
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_native_memory_allocation_and_writes_alongside_a_native_thread_creation_call
// Severity: HIGH
// Rationale: Inline native thread creation with memory staging is uncommon in routine administration.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check approved interop diagnostics and memory profilers. Verify thread start provenance with kernel telemetry.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/NtAllocateVirtualMemory/i
| CommandLine=/NtWriteVirtualMemory/i
| CommandLine=/::NtCreateThreadEx\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
