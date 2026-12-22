// SAM / SYSTEM / NTDS.dit Credential Hive Extraction (T1003.002, T1003.003)
#event_simpleName=ProcessRollup2 | CommandLine=/(reg\s+save\s+hklm\\(sam|system|security)|ntdsutil.*ifm|esentutl.*ntds\.dit)/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
