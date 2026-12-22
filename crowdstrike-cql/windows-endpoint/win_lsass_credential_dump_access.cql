// LSASS Memory Access / Credential Dumping (T1003.001)
#event_simpleName=/(ProcessRollup2|OpenProcess)/ | (TargetImageFileName=/\\lsass\.exe$/i OR CommandLine=/(comsvcs\.dll.*MiniDump|procdump.*lsass|sekurlsa)/i) | ImageFileName!=/(MsMpEng|csrss|wininit|services|svchost)\.exe$/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
