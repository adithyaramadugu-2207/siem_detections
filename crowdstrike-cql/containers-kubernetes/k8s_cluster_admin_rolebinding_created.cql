// Kubernetes ClusterRoleBinding to cluster-admin Created (T1098)
#event_simpleName=ProcessRollup2 | CommandLine=/kubectl.*create\s+clusterrolebinding.*cluster-admin/i | table([@timestamp, cid, ComputerName, CommandLine])
