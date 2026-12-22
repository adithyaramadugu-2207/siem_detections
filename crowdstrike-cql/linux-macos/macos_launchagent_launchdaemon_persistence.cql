#event_simpleName=/FileWritten/ | TargetFileName=/\/Library\/(LaunchAgents|LaunchDaemons)\/.*\.plist$/i | table([@timestamp, cid, ComputerName, UserName, TargetFileName])
