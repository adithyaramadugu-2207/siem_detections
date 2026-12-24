// Description: Flags command lines that clear history, stop auditing or delete audit rules.
// CVE: No specific CVE mapped
// Rule name: Command lines that clear history, stop auditing or delete audit rules
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: command_lines_that_clear_history_stop_auditing_or_delete_audit_rules
// Severity: HIGH
// MITRE ATT&CK: T1070.003, T1685.004
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2 | CommandLine=/(history\s+-c|rm.*\.bash_history|systemctl\s+stop\s+auditd|auditctl\s+-D)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
