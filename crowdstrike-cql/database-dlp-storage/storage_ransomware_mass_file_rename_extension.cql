// Mass File Modification / Ransomware Extension Append (T1486)
#event_simpleName=/FileWritten/ | TargetFileName=/\.(locked|encrypted|enc|ransom|crypt)$/i | groupBy([cid, ComputerName], function=count()) | _count >= 10
