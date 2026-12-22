// Unusual Burst of Cloud Compute / GPU Instances Launched (Cryptojacking) (T1496)
#event_simpleName=ProcessRollup2 | CommandLine=/(run-instances|vm\s+create|instances\s+create)/i | table([@timestamp, cid, ComputerName, CommandLine])
