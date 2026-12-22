// Description: Flags command lines that clear history, stop auditing or delete audit rules.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: linux_auditd_or_history_log_tamper
// MITRE ATT&CK: T1070.003, T1685.004
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2 | CommandLine=/(history\s+-c|rm.*\.bash_history|systemctl\s+stop\s+auditd|auditctl\s+-D)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
