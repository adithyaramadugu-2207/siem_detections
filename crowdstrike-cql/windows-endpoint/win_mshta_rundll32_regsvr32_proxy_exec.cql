// Signed Binary Proxy Execution (mshta/rundll32/regsvr32) (T1218.005, T1218.010, T1218.011)
#event_simpleName=ProcessRollup2 | ImageFileName=/(mshta|rundll32|regsvr32)\.exe$/i | CommandLine=/(http|javascript:|vbscript:|scrobj\.dll|\.sct)/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
