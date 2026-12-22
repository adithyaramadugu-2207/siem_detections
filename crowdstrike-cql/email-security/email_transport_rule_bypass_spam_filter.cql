// Exchange Transport Rule Created to Bypass Spam/AV Filtering (T1562)
#event_simpleName=ProcessRollup2 | CommandLine=/(New-TransportRule|Set-TransportRule)/i | table([@timestamp, cid, ComputerName, CommandLine])
