// Registry Run / RunOnce Persistence Modification (T1547.001)
#event_simpleName=/RegValueUpdate/ | RegObjectName=/\\Software\\Microsoft\\Windows\\CurrentVersion\\(Run|RunOnce)/i | table([@timestamp, cid, ComputerName, UserName, RegObjectName, RegStringValue])
