// Description: Event utility requests disabling the PowerShell Operational channel.
// CVE: No specific CVE mapped
// Severity: HIGH
// Rationale: Loss of security audit events can conceal later activity.
// Source: Windows process creation with host, full executable path and original arguments.
// Tuning: Check maintenance windows and confirm the resulting channel state.
// MITRE ATT&CK: T1685.001
// Enterprise visibility: Direct
// Related YARA-L rule: gap_disable_powershell_log

#event_simpleName=ProcessRollup2
| ImageFileName=/(^|\\)wevtutil\.exe$/i
| CommandLine=/\s+sl\s+/i
| CommandLine=/Microsoft-Windows-PowerShell\/Operational/i
| CommandLine=/\/e:false/i
| table([@timestamp, cid, aid, ComputerName, UserName, ImageFileName, TargetProcessId])
