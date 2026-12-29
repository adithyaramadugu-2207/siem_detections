// Description: Flags command lines associated with clearing Windows event logs.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1685.005
// Technique scope: Clear Windows Event Logs (Direct)
// Rule name: Windows event log clearing commands or security audit log clear events
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Windows
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: windows_event_log_clearing_commands_or_security_audit_log_clear_events
// Severity: HIGH
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2 | CommandLine=/\b(wevtutil(\.exe)?["\x27]?\s+(cl|clear-log)|Clear-EventLog|Remove-EventLog)\b/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
