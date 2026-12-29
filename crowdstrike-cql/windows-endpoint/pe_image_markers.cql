// Description: PowerShell references PE header handling alongside remote memory and thread operations.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1055.002
// Technique scope: Portable Executable Injection (Partial)
// Rule name: PowerShell references PE header handling alongside remote memory and thread operations
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_pe_header_handling_alongside_remote_memory_and_thread_operations
// Severity: HIGH
// Rationale: A remote thread may start in a manually mapped image.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check authorized PE analysis tools and confirm an image in private target memory.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/IMAGE_NT_HEADERS/i
| CommandLine=/VirtualAllocEx/i
| CommandLine=/::WriteProcessMemory\(/i
| CommandLine=/CreateRemoteThread/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
