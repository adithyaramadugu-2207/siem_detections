// Description: PowerShell references reading assembly resource bytes and loading an assembly.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: An embedded executable may run without a separate file.
// Source: Windows process creation with hostname, image path and full arguments.
// Tuning: Exclude approved application bootstrappers and inspect resource bytes and runtime module loads.
// MITRE ATT&CK: T1027.009
// Enterprise visibility: Partial
// Related YARA-L rule: p2_embedded_resource_load

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)powershell\.exe$/i
| CommandLine=/GetManifestResourceStream/i
| CommandLine=/ReadBytes/i
| CommandLine=/Assembly\]::Load/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
