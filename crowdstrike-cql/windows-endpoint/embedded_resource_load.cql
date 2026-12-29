// Description: PowerShell references reading assembly resource bytes and loading an assembly.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1027.009
// Technique scope: Embedded Payloads (Partial)
// Rule name: PowerShell references reading assembly resource bytes and loading an assembly
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: powershell_references_reading_assembly_resource_bytes_and_loading_an_assembly
// Severity: HIGH
// Rationale: An embedded executable may run without a separate file.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude approved application bootstrappers and inspect resource bytes and runtime module loads.
// Enterprise visibility: Partial

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/GetManifestResourceStream/i
| CommandLine=/ReadBytes/i
| CommandLine=/Assembly\]::Load/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
