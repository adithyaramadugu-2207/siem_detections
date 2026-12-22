// DMARC/SPF Failed External Email Delivered to Inbox (T1566)
#event_simpleName=ProcessRollup2 | ParentBaseFileName=/^outlook\.exe$/i | ImageFileName=/(powershell|cmd|wscript|mshta)\.exe$/i | table([@timestamp, cid, ComputerName, CommandLine])
