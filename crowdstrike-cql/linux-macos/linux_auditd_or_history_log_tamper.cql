#event_simpleName=ProcessRollup2 | CommandLine=/(history\s+-c|rm.*\.bash_history|systemctl\s+stop\s+auditd|auditctl\s+-D)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
