// Description: Flags command lines associated with clearing Windows event logs.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1070.001
// Severity: HIGH
// Related YARA-L rule: win_audit_log_cleared_wevtutil

#event_simpleName=ProcessRollup2 | CommandLine=/(wevtutil\s+cl|Clear-EventLog|Remove-EventLog)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
