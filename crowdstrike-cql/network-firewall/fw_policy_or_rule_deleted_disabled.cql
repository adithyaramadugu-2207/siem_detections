// Firewall Security Policy Disabled or Deleted (T1562.004)
#event_simpleName=ProcessRollup2 | CommandLine=/(netsh\s+advfirewall\s+set.*state\s+off|ufw\s+disable|iptables\s+-F)/i | table([@timestamp, cid, ComputerName, UserName, CommandLine])
