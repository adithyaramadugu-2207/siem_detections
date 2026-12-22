// Kubernetes DaemonSet Created (Cluster-Wide Persistence) (T1543)
#event_simpleName=ProcessRollup2 | CommandLine=/kubectl.*(create|apply).*daemonset/i | table([@timestamp, cid, ComputerName, CommandLine])
