// Description: Flags cron file changes or interactive crontab editing.
// CVE: No specific CVE mapped
// Rule name: Cron file changes or interactive crontab editing
// Prerequisites: CrowdStrike Falcon sensor and LogScale endpoint events | Linux
// Event streams: /(ProcessRollup2|FileWritten)/
// Query fields: #event_simpleName, TargetFileName, CommandLine, @timestamp, cid, ComputerName, UserName
// Related YARA-L rule: cron_file_changes_or_interactive_crontab_editing
// Severity: MEDIUM
// MITRE ATT&CK: T1053.003
// Enterprise visibility: Partial

#event_simpleName=/(ProcessRollup2|FileWritten)/ | (TargetFileName=/^(\/etc\/cron|\/var\/spool\/cron)/ OR CommandLine=/crontab\s+-e/) | table([@timestamp, cid, ComputerName, UserName, CommandLine, TargetFileName])
