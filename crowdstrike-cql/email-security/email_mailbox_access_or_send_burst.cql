// Anomalous Mailbox Read/Send Burst (BEC / XSS Abuse) (T1114)
#event_simpleName=ProcessRollup2 | ParentBaseFileName=/^(msedge|chrome|firefox)\.exe$/i | ImageFileName=/(powershell|cmd|wscript|mshta)\.exe$/i | table([@timestamp, cid, ComputerName, CommandLine])
