// Linux Cron Job / Systemd Timer Persistence (T1053.003)
#event_simpleName=/(ProcessRollup2|FileWritten)/ | (TargetFileName=/^(\/etc\/cron|\/var\/spool\/cron)/ OR CommandLine=/crontab\s+-e/) | table([@timestamp, cid, ComputerName, UserName, CommandLine, TargetFileName])
