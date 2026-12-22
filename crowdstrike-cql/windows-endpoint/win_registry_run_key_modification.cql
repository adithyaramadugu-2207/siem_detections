#event_simpleName=/RegValueUpdate/ | RegObjectName=/\\Software\\Microsoft\\Windows\\CurrentVersion\\(Run|RunOnce)/i | table([@timestamp, cid, ComputerName, UserName, RegObjectName, RegStringValue])
