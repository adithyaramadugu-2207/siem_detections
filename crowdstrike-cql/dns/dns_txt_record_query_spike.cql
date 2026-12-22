// High-Volume DNS TXT Record Queries (C2 / Stager) (T1071.004)
#event_simpleName=ProcessRollup2 | CommandLine=/(nslookup\s+-type=txt|Resolve-DnsName.*TXT|dig\s+TXT)/i | table([@timestamp, cid, ComputerName, CommandLine])
