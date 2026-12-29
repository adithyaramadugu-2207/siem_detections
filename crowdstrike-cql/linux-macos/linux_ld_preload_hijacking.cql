// Description: Flags LD_PRELOAD arguments or changes to the system preload file.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1574.006
// Technique scope: Dynamic Linker Hijacking (Partial)
// Rule name: LD_PRELOAD arguments or changes to the system preload file
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: /(ProcessRollup2|FileWritten)/
// Query fields: #event_simpleName, CommandLine, TargetFileName, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: ld_preload_arguments_or_changes_to_the_system_preload_file
// Severity: HIGH
// Enterprise visibility: Partial

#event_simpleName=/(ProcessRollup2|FileWritten)/ | (CommandLine=/LD_PRELOAD=/ OR TargetFileName=/^\/etc\/ld\.so\.preload$/) | table([@timestamp, cid, ComputerName, UserName, CommandLine, TargetFileName])
