// Description: Flags setuid mode changes or sudoers file modifications.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: linux_sudo_suid_privilege_escalation
// MITRE ATT&CK: T1548.001, T1548.003
// Enterprise visibility: Partial

#event_simpleName=/(ProcessRollup2|FileWritten)/ | ((ImageFileName=/\/chmod$/ AND CommandLine=/(\+s|u\+s|\s4[0-7]{3}\s)/) OR TargetFileName=/^\/etc\/sudoers/) | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine, TargetFileName])
