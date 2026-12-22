// Description: Flags cron file changes or interactive crontab editing.
// CVE: No specific CVE mapped
// Severity: MEDIUM
// Related YARA-L rule: linux_cron_persistence_modification
// MITRE ATT&CK: T1053.003
// Enterprise visibility: Partial

#event_simpleName=/(ProcessRollup2|FileWritten)/ | (TargetFileName=/^(\/etc\/cron|\/var\/spool\/cron)/ OR CommandLine=/crontab\s+-e/) | table([@timestamp, cid, ComputerName, UserName, CommandLine, TargetFileName])
