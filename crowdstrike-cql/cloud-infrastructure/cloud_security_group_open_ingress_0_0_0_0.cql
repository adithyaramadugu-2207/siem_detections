// Cloud Security Group / Firewall Opened to 0.0.0.0/0 on Sensitive Port (T1562.007)
#event_simpleName=ProcessRollup2 | CommandLine=/(authorize-security-group-ingress|0\.0\.0\.0\/0)/i | table([@timestamp, cid, ComputerName, CommandLine])
