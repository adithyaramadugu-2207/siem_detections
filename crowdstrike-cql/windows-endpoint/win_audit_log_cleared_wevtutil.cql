// Description: Flags command lines associated with clearing Windows event logs.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: win_audit_log_cleared_wevtutil
// MITRE ATT&CK: T1685.005
// Enterprise visibility: Direct

#event_simpleName=ProcessRollup2 | CommandLine=/(wevtutil\s+cl|Clear-EventLog|Remove-EventLog)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
