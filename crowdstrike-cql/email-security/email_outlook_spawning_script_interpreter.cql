// Email Client (Outlook/Thunderbird) Spawning Shell or Script (T1204.002, T1059)
#event_simpleName=ProcessRollup2 | ParentBaseFileName=/^(outlook|thunderbird)\.exe$/i | ImageFileName=/(powershell|cmd|wscript|cscript|mshta|rundll32)\.exe$/i | table([@timestamp, cid, ComputerName, CommandLine])
