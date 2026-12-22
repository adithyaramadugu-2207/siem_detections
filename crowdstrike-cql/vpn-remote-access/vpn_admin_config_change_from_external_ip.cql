// VPN Gateway Admin Config Change From External IP (T1098)
#event_simpleName=ProcessRollup2 | CommandLine=/(curl|python).*\/api\//i | table([@timestamp, cid, ComputerName, CommandLine])
