// Email Gateway Delivered Risky Attachment (.iso/.lnk/.html/.hta) (T1566.001)
#event_simpleName=/FileWritten/ | TargetFileName=/\\(Downloads|Temp|INetCache)\\.*\.(iso|img|lnk|hta)$/i | table([@timestamp, cid, ComputerName, TargetFileName])
