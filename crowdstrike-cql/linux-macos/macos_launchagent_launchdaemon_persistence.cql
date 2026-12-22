// macOS LaunchAgent or LaunchDaemon Creation (T1543.001, T1543.004)
#event_simpleName=/FileWritten/ | TargetFileName=/\/Library\/(LaunchAgents|LaunchDaemons)\/.*\.plist$/i | table([@timestamp, cid, ComputerName, UserName, TargetFileName])
