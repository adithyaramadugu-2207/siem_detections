// Active Directory DCSync Directory Replication Abuse (T1003.006)
#event_simpleName=ProcessRollup2 | CommandLine=/(lsadump::dcsync|secretsdump)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
