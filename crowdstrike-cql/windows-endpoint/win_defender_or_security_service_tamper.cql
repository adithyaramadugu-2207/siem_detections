// Windows Defender or Security Tool Tampering (T1562.001)
#event_simpleName=ProcessRollup2 | CommandLine=/(DisableRealtimeMonitoring|ExclusionPath|sc\s+(stop|delete)\s+(WinDefend|Sense))/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
