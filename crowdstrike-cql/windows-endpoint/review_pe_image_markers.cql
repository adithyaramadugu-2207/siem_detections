// Description: PowerShell references PE header handling alongside remote memory and thread operations.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A remote thread may start in a manually mapped image.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check authorized PE analysis tools and confirm an image in private target memory.
// MITRE ATT&CK: T1055.002
// Enterprise visibility: Partial
// Related YARA-L rule: review_pe_image_markers

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/IMAGE_NT_HEADERS/i
| CommandLine=/VirtualAllocEx/i
| CommandLine=/::WriteProcessMemory\(/i
| CommandLine=/CreateRemoteThread/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
