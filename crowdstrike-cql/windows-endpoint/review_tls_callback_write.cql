// Description: PowerShell references a TLS callback directory alongside remote memory writes and thread resumption.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A modified initialization callback may redirect execution before normal startup.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Review interop testing and verify a changed callback pointer and execution in the target process.
// MITRE ATT&CK: T1055.005
// Enterprise visibility: Partial
// Related YARA-L rule: review_tls_callback_write

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/IMAGE_TLS_DIRECTORY/i
| CommandLine=/AddressOfCallBacks/i
| CommandLine=/::WriteProcessMemory\(/i
| CommandLine=/ResumeThread/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
