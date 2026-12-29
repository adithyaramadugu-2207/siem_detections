// Description: PowerShell references a TLS callback directory alongside remote memory writes and thread resumption.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1055.005
// Technique scope: Thread Local Storage (Partial)
// Rule name: PowerShell references a TLS callback directory alongside remote memory writes and thread resumption
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_a_tls_callback_directory_alongside_remote_memory_writes_and_thread_resumption
// Severity: HIGH
// Rationale: A modified initialization callback may redirect execution before normal startup.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review interop testing and verify a changed callback pointer and execution in the target process.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/IMAGE_TLS_DIRECTORY/i
| CommandLine=/AddressOfCallBacks/i
| CommandLine=/::WriteProcessMemory\(/i
| CommandLine=/ResumeThread/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
