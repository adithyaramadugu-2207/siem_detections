#event_simpleName=/FileWritten/ | TargetFileName=/\.(locked|encrypted|enc|ransom|crypt)$/i | groupBy([cid, aid, ComputerName], function=count()) | _count >= 10
