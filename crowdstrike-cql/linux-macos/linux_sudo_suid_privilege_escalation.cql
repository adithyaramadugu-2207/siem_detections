// Description: Chmod arguments request set-ID permissions or a sudoers file changes. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// Rule name: Chmod arguments request set-ID permissions or a sudoers file changes
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: /(ProcessRollup2|FileWritten)/
// Query fields: #event_simpleName, ImageFileName, CommandLine, TargetFileName, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: setuid_mode_changes_or_sudoers_file_modifications
// Severity: HIGH
// MITRE ATT&CK: T1548.001, T1548.003
// Enterprise visibility: Partial

#event_simpleName=/(ProcessRollup2|FileWritten)/ | ((ImageFileName=/\/chmod$/ AND CommandLine=/(\+s|u\+s|\s4[0-7]{3}\s)/) OR TargetFileName=/^\/etc\/sudoers/) | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine, TargetFileName])
