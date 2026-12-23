// Description: C sharp compilation references temporary storage and executable output.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Rationale: Unexpected local compilation can avoid prebuilt artifact inspection.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude build systems and verify source delivery and output execution.
// MITRE ATT&CK: T1027.004
// Enterprise visibility: Partial
// Related YARA-L rule: p2_temporary_csharp_compile

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)csc\.exe$/i
| CommandLine=/\/out:/i
| CommandLine=/\\Temp\\/i
| CommandLine=/\.exe/i
| CommandLine=/\.cs/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
