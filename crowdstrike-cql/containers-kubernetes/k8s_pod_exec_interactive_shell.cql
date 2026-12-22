// Interactive Shell Executed Inside Running Container (kubectl exec) (T1609)
#event_simpleName=ProcessRollup2 | CommandLine=/(kubectl\s+exec|docker\s+exec).*(\/bin\/sh|\/bin\/bash|sh|bash)/i | table([@timestamp, cid, ComputerName, CommandLine])
