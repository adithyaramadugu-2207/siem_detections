// Description: Cron file activity or a command requesting crontab editing. Verify the resulting state and review the initiating process and user.
// CVE: No specific CVE mapped
// MITRE ATT&CK: T1053.003
// Technique scope: Cron (Partial)
// Rule name: Cron file activity or a command requesting crontab editing
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: /(ProcessRollup2|FileWritten)/
// Query fields: #event_simpleName, TargetFileName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: linux_cron_file_activity_or_crontab_edit
// Severity: MEDIUM
// Enterprise visibility: Partial

#event_simpleName=/(ProcessRollup2|FileWritten)/ | (TargetFileName=/^(\/etc\/cron|\/var\/spool\/cron)/ OR CommandLine=/crontab\s+-e/) | table([@timestamp, cid, ComputerName, UserName, CommandLine, TargetFileName])
