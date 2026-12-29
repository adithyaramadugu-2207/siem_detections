// Description: CMSTP silently processes a temporary connection profile.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1218.003
// Technique scope: CMSTP (Direct)
// Rule name: CMSTP silently processes a temporary connection profile
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: cmstp_silently_processes_a_temporary_connection_profile
// Severity: HIGH
// Rationale: An untrusted profile can invoke external programs.
// Source: Windows process creation with host, target image and arguments.
// Tuning: Inspect the INF and exclude signed VPN rollouts.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)cmstp\.exe$/i
| CommandLine=/\s+\/s\s+/i
| CommandLine=/\\Temp\\/i
| CommandLine=/\.inf/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
