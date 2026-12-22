// WAF Policy Switched From Block to Detect-Only (T1562)
#event_simpleName=ProcessRollup2 | CommandLine=/waf.*disable/i | table([@timestamp, cid, ComputerName, CommandLine])
