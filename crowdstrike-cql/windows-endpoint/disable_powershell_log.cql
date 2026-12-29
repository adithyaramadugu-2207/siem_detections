// Description: Event utility requests disabling the PowerShell Operational channel.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1685.001
// Technique scope: Disable or Modify Windows Event Log (Direct)
// Rule name: Event utility requests disabling the PowerShell Operational channel
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, ImageFileName, CommandLine, @timestamp, cid, aid, ComputerName, UserName, TargetProcessId
// Related YARA-L rule: event_utility_requests_disabling_the_powershell_operational_channel
// Severity: HIGH
// Rationale: Loss of security audit events can conceal later activity.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Check maintenance windows and confirm the resulting channel state.
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wevtutil\.exe$/i
| CommandLine=/\s+sl\s+/i
| CommandLine=/Microsoft-Windows-PowerShell\/Operational/i
| CommandLine=/\/e:false/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
