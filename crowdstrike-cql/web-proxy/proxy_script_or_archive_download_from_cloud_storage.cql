// Executable/Archive Download From Public Cloud Buckets (T1105)
#event_simpleName=ProcessRollup2 | CommandLine=/(s3\.amazonaws\.com|blob\.core\.windows\.net|storage\.googleapis\.com)/i | table([@timestamp, cid, ComputerName, CommandLine])
