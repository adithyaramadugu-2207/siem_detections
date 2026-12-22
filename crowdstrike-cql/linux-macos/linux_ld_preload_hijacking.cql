// Description: Flags LD_PRELOAD arguments or changes to the system preload file.
// CVE: No specific CVE mapped
// Severity: HIGH
// Related YARA-L rule: linux_ld_preload_hijacking
// MITRE ATT&CK: T1574.006
// Enterprise visibility: Partial

#event_simpleName=/(ProcessRollup2|FileWritten)/ | (CommandLine=/LD_PRELOAD=/ OR TargetFileName=/^\/etc\/ld\.so\.preload$/) | table([@timestamp, cid, ComputerName, UserName, CommandLine, TargetFileName])
