// Description: Flags commands that reference the Linux shadow password file.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1003.008
// Technique scope: /etc/passwd and /etc/shadow (Partial)
// Rule name: Access to the Linux shadow password file or commands referencing it
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: ProcessRollup2
// Query fields: #event_simpleName, CommandLine, @timestamp, cid, ComputerName, UserName, ImageFileName
// Related YARA-L rule: access_to_the_linux_shadow_password_file_or_commands_referencing_it
// Severity: HIGH
// Enterprise visibility: Partial
// Scope: Command evidence only. Collect account database file access separately.

#event_simpleName=ProcessRollup2 | CommandLine=/(cat|grep|awk|cp|tar).*\/etc\/shadow/ | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
