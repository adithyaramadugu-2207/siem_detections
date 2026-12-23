// Description: PowerShell references native procedure lookup and delegate conversion.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: A dynamically resolved call can obscure the API used.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check script block records, interop tooling and actual runtime invocation.
// MITRE ATT&CK: T1027.007
// Enterprise visibility: Partial
// Related YARA-L rule: p2_managed_api_lookup

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/GetProcAddress/i
| CommandLine=/GetDelegateForFunctionPointer/i
| CommandLine=/GetModuleHandle/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
