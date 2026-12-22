// Cloud Threat Detection Service (GuardDuty/Defender/SCC) Disabled (T1562.001)
#event_simpleName=ProcessRollup2 | CommandLine=/(guardduty\s+delete-detector|guardduty\s+update-detector)/i | table([@timestamp, cid, ComputerName, CommandLine])
