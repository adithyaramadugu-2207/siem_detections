// Description: Command line requests shell history removal, audit shutdown or audit rule deletion. Verify the change on the host and inspect the initiating session.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1070.003, T1685.004
// Technique scope: Clear Command History | Disable or Modify Linux Audit System Log (Direct)
// Rule name: Command line requests shell history removal, audit shutdown or audit rule deletion
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: linux_history_or_audit_removal_commands
// Severity: HIGH
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2 | CommandLine=/\b(history\s+-c\b|rm\s+[^;|]*\.bash_history\b|systemctl\s+stop\s+auditd\b|auditctl\s+-D\b)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
