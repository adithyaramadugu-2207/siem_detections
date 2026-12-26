// Description: Command line requests shell history removal, audit shutdown or audit rule deletion. Verify the change on the host and inspect the initiating session.
// CVE: No specific CVE mapped
// Rule name: Command line requests shell history removal, audit shutdown or audit rule deletion
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: command_lines_that_clear_history_stop_auditing_or_delete_audit_rules
// Severity: HIGH
// MITRE ATT&CK: T1070.003, T1685.004
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2 | CommandLine=/(history\s+-c|rm.*\.bash_history|systemctl\s+stop\s+auditd|auditctl\s+-D)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
