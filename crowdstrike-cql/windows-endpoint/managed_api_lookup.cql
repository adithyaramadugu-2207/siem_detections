// Description: PowerShell references native procedure lookup and delegate conversion.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1027.007
// Technique scope: Dynamic API Resolution (Partial)
// Rule name: PowerShell references native procedure lookup and delegate conversion
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_native_procedure_lookup_and_delegate_conversion
// Severity: HIGH
// Rationale: A dynamically resolved call can obscure the API used.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Check script block records, interop tooling and actual runtime invocation.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/GetProcAddress/i
| CommandLine=/GetDelegateForFunctionPointer/i
| CommandLine=/GetModuleHandle/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
