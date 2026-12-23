// Description: Application virtualization injector targets a running process with a DLL.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Explicit injection requests can transfer execution into another process.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Baseline App-V deployments and verify library provenance.
// MITRE ATT&CK: T1218.013, T1055.001
// Enterprise visibility: Direct
// Related YARA-L rule: gap_mavinject_library

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)mavinject\.exe$/i
| CommandLine=/\/INJECTRUNNING/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
