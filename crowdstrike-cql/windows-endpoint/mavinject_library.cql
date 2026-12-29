// Description: Application virtualization injector targets a running process with a DLL.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1218.013, T1055.001
// Technique scope: Mavinject | Dynamic-link Library Injection (Direct)
// Rule name: Application virtualization injector targets a running process with a DLL
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: application_virtualization_injector_targets_a_running_process_with_a_dll
// Severity: HIGH
// Rationale: Explicit injection requests can transfer execution into another process.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Baseline App-V deployments and verify library provenance.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)mavinject\.exe$/i
| CommandLine=/\/INJECTRUNNING/i
| CommandLine=/\.dll\b/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
