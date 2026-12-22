// WAF Path Traversal / Local File Inclusion Attempt (T1190)
#event_simpleName=ProcessRollup2 | CommandLine=/(\.\.|%2e%2e).*(\/etc\/passwd|web\.config)/i | table([@timestamp, cid, ComputerName, CommandLine])
