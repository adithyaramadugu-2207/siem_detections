#event_simpleName=/FileWritten/ | TargetFileName=/(^|\\)[E-Z]:\\/i | groupBy([cid, aid, ComputerName], function=count()) | _count >= 50
