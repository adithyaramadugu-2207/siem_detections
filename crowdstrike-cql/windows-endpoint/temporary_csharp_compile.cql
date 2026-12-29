// Description: C sharp compilation references temporary storage and executable output.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1027.004
// Technique scope: Compile After Delivery (Partial)
// Rule name: C sharp compilation references temporary storage and executable output
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: c_sharp_compilation_references_temporary_storage_and_executable_output
// Severity: MEDIUM
// Rationale: Unexpected local compilation can avoid prebuilt artifact inspection.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Exclude build systems and verify source delivery and output execution.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)csc\.exe$/i
| CommandLine=/\/out:/i
| CommandLine=/\\Temp\\/i
| CommandLine=/\.exe/i
| CommandLine=/\.cs/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
