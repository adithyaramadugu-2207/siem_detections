// SSH Authorized Keys Modification for Persistence (T1098.004)
#event_simpleName=/FileWritten/ | TargetFileName=/\.ssh\/authorized_keys$/ | table([@timestamp, cid, ComputerName, UserName, TargetFileName])
