// Description: InstallUtil requests uninstallation of a temporary assembly.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1218.004
// Technique scope: InstallUtil (Direct)
// Rule name: InstallUtil requests uninstallation of a temporary assembly
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: installutil_requests_uninstallation_of_a_temporary_assembly
// Severity: HIGH
// Rationale: Installer callbacks can execute untrusted code.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Verify publisher and exclude approved repair jobs.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)InstallUtil\.exe$/i
| CommandLine=/\s+\/u\s+/i
| CommandLine=/\\Temp\\/i
| CommandLine=/\.dll/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
