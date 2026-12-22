// HTTP Executable Download Directly From Raw IPv4 (T1105)
#event_simpleName=ProcessRollup2 | CommandLine=/https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/i | ImageFileName=/(curl|wget|powershell|bitsadmin|certutil)\.exe$/i | table([@timestamp, cid, ComputerName, CommandLine])
