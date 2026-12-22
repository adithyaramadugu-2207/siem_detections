// Kubernetes Privileged Container or HostPID Pod Created (T1611)
#event_simpleName=ProcessRollup2 | CommandLine=/(kubectl.*apply|docker\s+run.*--privileged)/i | table([@timestamp, cid, ComputerName, CommandLine])
