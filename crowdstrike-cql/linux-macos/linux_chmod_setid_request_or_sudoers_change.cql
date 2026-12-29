// Description: Chmod arguments request set-ID permissions or a sudoers file changes. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1548.001, T1548.003
// Technique scope: Setuid and Setgid | Sudo and Sudo Caching (Partial)
// Rule name: Chmod arguments request set-ID permissions or a sudoers file changes
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: /(ProcessRollup2|FileWritten)/
// Query fields: #event_simpleName, ImageFileName, CommandLine, TargetFileName, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: linux_chmod_setid_request_or_sudoers_change
// Severity: HIGH
// Enterprise visibility: Partial

#event_simpleName=/(ProcessRollup2|FileWritten)/ | ((ImageFileName=/\/chmod$/ AND CommandLine=/(\+s|u\+s|\s4[0-7]{3}\s)/) OR TargetFileName=/^\/etc\/sudoers/) | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine, TargetFileName])
