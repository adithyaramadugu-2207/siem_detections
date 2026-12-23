// Description: PowerShell references native memory allocation and writes alongside a native thread creation call.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Inline native thread creation with memory staging is uncommon in routine administration.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check approved interop diagnostics and memory profilers. Verify thread start provenance with kernel telemetry.
// MITRE ATT&CK: T1106
// Enterprise visibility: Partial
// Related YARA-L rule: review_native_thread_memory

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/NtAllocateVirtualMemory/i
| CommandLine=/NtWriteVirtualMemory/i
| CommandLine=/::NtCreateThreadEx\(/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
