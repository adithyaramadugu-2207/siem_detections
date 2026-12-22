// LOLBin Remote Download via Certutil or Bitsadmin (T1105, T1140)
#event_simpleName=ProcessRollup2 | ImageFileName=/(certutil|bitsadmin)\.exe$/i | CommandLine=/(-urlcache|-decode|\/transfer|http)/i | table([@timestamp, cid, ComputerName, UserName, ImageFileName, CommandLine])
